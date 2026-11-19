# makeconfirm implementation plan

For each Linux build context, export one `kbuild.smt2` file. It contains a named Boolean condition for each Makefile target in the model. Users can select a target by name or by the C source or Rust crate root that its compiler command takes as input. They can query the Kbuild model alone or combine it with Kconfig to find one complete Linux `.config` for several targets.

## What a build formula means

Use a clean build in a separate output directory as the reference. Record the source revision, local changes, and initial filesystem state. Record `ARCH`, `SRCARCH`, the goals, the environment, and command-line overrides. Identify the host and target tools, the shell, and the GNU Make version and features. Use the same context for Kconfig, Kbuild, and witness verification. Start with the normal kernel build and its enabled modules. Support other goals explicitly. An explicit `make path/file.o` can bypass a parent directory condition.

For each target, record when the selected goals reach its build rule. Cover explicit rules and targets that Make derives from pattern or implicit rules. For example, `obj-$(CONFIG_DEMO) += demo.o` can select a compiler command for `demo.c`. Record `demo.o` as the target and `demo.c` as its primary source. Track built-in, module, and host-tool roles. Preserve the origin of generated sources and distinguish source-tree paths from output-tree paths.

Index only primary sources of compiler commands. A C `#include`, Rust `mod`, or Rust `include!` alone creates neither a target predicate nor a source entry. If Make also compiles that file directly, index only the direct compilation. A rule that generates an included file still has a target for the generation step.

For a source query, combine each matching target condition with the condition that selects that primary input. Use `OR` across matches. This also covers two different rules that can build the same object from different sources.

For fixed context `E`, let `C` contain Kconfig values, `I` the inputs from `auto.conf`, and `T` the target predicates. For an indexed source, form this query in the shared model.

```text
compiled(s) = OR over matching rules r of (T[target(r)] AND r selects s as primary input)

Kconfig(C, E) AND AutoConf(C, I, E) AND Kbuild(I, T, E)
              AND compiled(first_source) AND compiled(second_source)
```

Define each target predicate by equivalence to its selection condition. A query asserts only its requested selections. Other targets can take either value permitted by the build rules. Use typed SMT terms as the sole symbolic representation. Verify a configuration witness by building the requested goals.

## 1. Establish the configuration interface

- Use the workspace Z3 dependency and the existing `makefile-lossless` parser in GNU mode. Give `makeconfirm` a library for encoding and a thin executable for file export. Audit the parser against GNU Make fixtures. Preserve raw text, whitespace, expansion boundaries, and source locations. Extend the parser where a valid construct loses information. [Current crate](Cargo.toml) · [GNU Make manual](https://www.gnu.org/software/make/manual/make.html)
- Expose the Kconfig symbol table and the values that Linux actually writes to `include/config/auto.conf`. A Boolean `X` uses the SMT symbol `X`. A tristate uses the existing `X>=m` and `X>=y` symbols. Reuse the ladder and module constraints. Integers and hex values use SMT `Int` with their existing signed and unsigned bounds. Strings use SMT `String`. [Existing SMT types](../kconfirm-smt/src/symbol_table.rs) · [Tristate constructors](../z3-ternary/src/lib.rs)
- Give each Make input a defined flag and the text that Kconfig emits. For example, Kconfig symbol `DEMO` supplies Make variable `CONFIG_DEMO`. Linux omits disabled Boolean and tristate options from `auto.conf`. It writes `y` or `m` for enabled options. Implement the revision's emission rules for numbers and strings, including empty values and omitted symbols. Read the emitted assignments with GNU Make semantics. Test strings with `$`, `#`, and whitespace. Two hex values can compare equal as integers and differ under `ifeq`. Preserve observable spelling through witness generation. Compare the projection with real `syncconfig` output. A Make assignment, the environment, or the command line can still set a variable absent from `auto.conf`.
- Keep the crate dependencies acyclic. Today `kconfirm-smt → kconfirm-linux → kconfirm-lib`. The Linux executable uses `kconfirm-lib`. Before adding the reverse dependency, extract the shared architecture helpers into a small leaf library. Keep the current `kconfirm-linux` public functions and executable through re-exports. Point `kconfirm-smt` at the leaf. Then `kconfirm-lib` can call both encoders and `kconfirm-cli` can call the library operation. Test the existing entry points with `cargo build --workspace --locked`.

**First milestone.** Export one object controlled by `obj-$(CONFIG_DEMO)`. Check all three values with GNU Make and Z3. With `n`, the build skips the object. With `m`, it builds the module. With `y`, it builds the object into the kernel. When `CONFIG_MODULES=n`, the combined query for `m` must be UNSAT.

## 2. Implement GNU Make evaluation directly in SMT

Keep the ordered Make statements, expression tree, variable bindings, scopes, rule database, and filesystem effects. Give each update an SMT path condition. For a parent condition `p` and test `q`, evaluate the two arms under `p AND q` and `p AND NOT q`. For a GNU Make `include` directive, also apply the condition under which Make produced its filename. Join alternative values with `ite` or guarded definitions. Preserve string order, whitespace, duplicate words, and the distinction between an undefined variable and a defined empty variable. For `ifdef`, expand the variable name. Test whether its stored value is nonempty before expanding that value.

| Area | Required behavior |
| --- | --- |
| Assignments and scope | Implement recursive, immediate, immediately expanded recursive, append, conditional, and shell assignments for the selected GNU Make version. Cover computed names, substitution references, `define`, `undefine`, `override`, exports, environment and command-line precedence, target-specific, pattern-specific, and private values. |
| Expressions | Cover the complete built-in function list for that Make version. Include lazy `if`, `and` and `or`, word and pattern functions, `subst`, `patsubst`, `foreach`, `let`, `call`, `value`, `origin`, `flavor`, and filesystem functions. Preserve argument evaluation order and branch effects. Make's `and` and `or` return text. |
| Parsing and expansion phases | Handle nested and chained conditionals, escaping of `$`, nested variable references, `eval` expansion and reparsing, secondary expansion, generated and optional includes, and Make restarts. Retain automatic variables for the target and phase where GNU Make defines them. |
| Rules and recursion | Implement explicit, static pattern, implicit, suffix, double-colon, and grouped rules. Follow GNU Make's rule selection, prerequisite order, search paths, order-only prerequisites, special targets, recipe execution, and recursive `$(MAKE)` with inherited flags, working directory, and variables. |

Use SMT Boolean terms for control and equality. Use strings or lossless byte sequences for Make text. Derive word lists only for functions that split words. Resolve computed names against the bindings in scope, with an undefined result when no name matches. Compile symbolic arguments over their full domain. Share repeated terms, simplify constant branches, and cache expansions with their scope and observable inputs. Keep evaluation order and side effects. Measure peak memory, term count, encoding time, and query time on Linux. [GNU Make evaluation rules](https://www.gnu.org/software/make/manual/make.html) · [GNU Make `eval`](https://www.gnu.org/software/make/manual/html_node/Eval-Function.html)

### Shell expressions and external programs

`FLAGS := 6 & 4` assigns the text `6 & 4`. In this separate example, `FLAGS` contains a number. Make expands the argument to its `shell` function. The shell then performs the arithmetic.

```makefile
ifeq ($(shell echo $$(( $(FLAGS) & 4 ))),4)
obj-y += masked.o
endif
```

For a shell with 64-bit arithmetic, derive `flags64` from the Make value of `FLAGS`. Encode this test as `(= (bvand flags64 (_ bv4 64)) (_ bv4 64))`. With `FLAGS=6`, Make selects `masked.o`. With `FLAGS=2`, it skips the object. Model the shell's numeric syntax, signedness, shifts, overflow or errors, exit status, and output formatting. GNU Make also transforms newlines in shell output and sets `.SHELLSTATUS`. [GNU Make shell function](https://www.gnu.org/software/make/manual/html_node/Shell-Function.html) · [SMT-LIB bit-vector operations](https://smt-lib.org/theories-FixedSizeBitVectors.shtml)

Evaluate configuration-independent probes once in the recorded environment. For configuration-dependent commands, use verified symbolic semantics or execute each proven distinct combination of arguments, environment, and input files. Associate stdout, status, and file effects with that combination. Handle `!=`, `$(file ...)`, generators, compiler probes, and enabled extensions such as `load` or Guile through the same effect model. Keep branch-specific changes isolated. Capture nondeterministic inputs or establish that the result is independent of them.

GNU Make can execute arbitrary programs. No algorithm can decide termination for all such programs. Inventory the constructs and commands in each Linux revision. Implement each reachable case and compare its result with GNU Make. Exclude configurations with a fatal Make error from witness queries for those goals. A required Makefile that Make cannot find or remake is one example. If an effect, generated name, or termination condition remains unresolved, record its location, guard, and affected targets. An unresolved Makefile include can affect the entire tree. Return **incomplete** for an affected query. Export a standalone model only for a scope with exact coverage. A solver timeout returns **unknown**.

## 3. Derive target conditions and index primary sources

1. Start at the real top-level Makefile. Follow architecture Makefiles, Kbuild includes, sub-makes, and goal prerequisites through `scripts/Makefile.*`. Preserve parent conditions across directory boundaries. Propagate conditions from the requested roots. Revisit an edge when another path adds a new condition. Combine multiple routes to the same target with `OR`. A cycle alone cannot make a target reachable. [Linux Kbuild rules](https://docs.kernel.org/kbuild/makefiles.html)
2. Follow the actual rules for `obj-y`, `obj-m`, libraries, composites, host tools, generators, and custom recipes. Track the output role and the compiler input for each action. A loadable composite can use `foo-m` members. Resolve competing `.c`, `.S`, `.rs`, and generated inputs by Make's rule selection. An object basename alone gives insufficient information.
3. For each compiler command, record the output target and the C translation unit or Rust crate root passed to the compiler. Store the condition for that rule and input. Read generated dependency files when Make uses them as prerequisites. A dependency-file entry alone does not qualify a file for the source index.
4. Emit a stable Boolean for each target and each applicable role. Store the originating rule and the path from the goal to the target. Map each primary source path to its target, role, and input-selection condition. Keep each target's full path so that identically named objects in different directories stay distinct.

## 4. Export, combine, and solve

**Standalone Make model.** Emit all target predicates in one deterministic `kbuild.smt2` per build context. Declare shared Make inputs once and define common subexpressions once. Declare each public target predicate and assert its equivalence to its build condition. Keep target requests and `check-sat` outside the reusable body. Use distinct namespaces for inputs, internal terms, and target predicates. Encode path bytes reversibly, including SMT quoting characters. Store the format version, build context, input catalogue, target and primary-source indexes, and completeness information in comments. Index entries refer to the SMT names for targets and any input-selection conditions. The executable can obtain the symbol catalogue from the Linux tree or from a compatible Kconfig export. The standalone model accepts explicit Make input values.

For example, a fixture with `obj-$(CONFIG_DEMO) += demo.o` and an actual `demo.c` should allow this standalone query. The identifiers below are part of the proposed interface.

```sh
cat kbuild.smt2 - <<'SMT' | z3 -in
(assert |mk.in.defined.DEMO|)
(assert (= |mk.in.text.DEMO| "m"))
(assert |mk.target.module.demo.o|)
(check-sat)
SMT
```

**Combined model.** Put the `AutoConf` bindings in the new Kconfig export. The conjunction of the two model bodies then contains the complete query base. Import both files through one typed declaration registry. Check the context and interface versions. Emit shared declarations once and reject inconsistent sorts or definitions. For the tristate fixture, bind `mk.in.defined.DEMO` to `DEMO>=m` and its text to `(ite |DEMO>=y| "y" (ite |DEMO>=m| "m" ""))`. Use the actual emission condition for each symbol. For names absent from the complete Kconfig catalogue, the Make encoder sets the imported defined flag to false. Make can still apply variable assignments and overrides. The existing Kconfig preprocessor can leave unresolved calls unconstrained. Report incomplete coverage if a query depends on such a call. [Kconfig model and preprocessor options](../kconfirm-smt/src/lib.rs)

**Rust API and witness.** Expose a `kconfirm-lib` operation that accepts targets or primary sources and an optional role. Use one Z3 context for both encoders. Bind Make inputs through `SmtModel::symbols()` and the new `auto.conf` projection. Add the Make assertions to `SmtModel::solver()`. Use solver `push` and `pop` around each request. Resolve source paths through the index and assert all requested selections together. For SAT, pass the joint model to `SmtModel::render_config`. Preserve defaults, hidden symbols, choices, scalar spelling, and the rules for which settings to write. In a fully analyzed context, report **no compilation target** for a source without a direct compilation. Report UNSAT for a known target whose condition conflicts with the request. Keep solver unknown and incomplete coverage distinct.

The current saved Kconfig model contains symbol types and constraints. Its loader lacks the metadata used to write a witness. Extend the versioned export with the projection, write gates, choice information, and formatting data needed to reproduce the live renderer. Continue to read existing files for their supported operations. To write a witness from a legacy file, rebuild its metadata from the matching tree and verify the match. Test that live, reloaded, and standalone Z3 queries agree. [Current export and loader](../kconfirm-smt/src/model_file.rs)

Set `$tree` to the Linux source directory. Run these proposed commands in a kernel build environment with Rust support.

```sh
export ARCH=x86
kconfirm-smt --linux "$tree" --output-smt-lib kconfig.smt2
makeconfirm encode --linux "$tree" --arch "$ARCH" --goal all --output-smt-lib kbuild.smt2
kconfirm-cli build-config --kconfig-smt kconfig.smt2 --make-smt kbuild.smt2 \
  --source drivers/net/dummy.c --source samples/rust/rust_minimal.rs \
  --output-config witness.config --output-smt-lib query.smt2
z3 -smt2 query.smt2
```

The optional `query.smt2` includes both models, all bindings, the requested target selections, and `check-sat`. The CLI uses the library operation to write one complete `.config` from the joint assignment.

## 5. Verify each release milestone

| Milestone | Evidence required |
| --- | --- |
| GNU Make expressions | Run the GNU Make conformance cases relevant to the selected version. Exhaustively enumerate small configuration fixtures. Compare the expanded values, defined flags, status, rule selection, and both outcomes of each SMT target predicate with GNU Make. Include nested `ifdef/else`, conditional Makefile includes, `$(if ...)`, three-way `subst`, `eval`, shell masks, and identifier collisions. |
| Kernel build graph | Test built-in and modular composites, two paths to one member, parent directory conditions, and competing primary sources for one target. Cover generated C sources, Rust crate roots, custom recipes, and host tools. Repeat with a different traversal order and in an `O=` build. |
| Source lookup | Use a C file read only through `#include` and a Rust file read only through `mod` or `include!`. Give neither file a Make rule. Each lookup must report **no compilation target**. Check that the export has no predicate for either file. Also test a C file compiled directly under one option and included by another target under a second option. Only the direct compilation may satisfy its source query. |
| Linux coverage | Start with x86 and arm64, then run each architecture supplied by the test trees. Record exact revisions, contexts, and goals. Compare predicted targets and primary sources with clean builds from fixed configurations, `defconfig`, and `randconfig`. Check both missing and extra entries. Use compiler command lines, Kbuild `.cmd` files, and link and archive inputs. Retain the smallest failing case. |
| Complete configurations | Request one directly compiled C file and one Rust crate root together. Also test an incompatible pair and a known target that the selected goals cannot reach. For each SAT result, install the witness as `.config` in a fresh output tree. Run `olddefconfig` and `syncconfig`. Compare effective settings and build the **original goals**. Confirm each requested target and its primary compiler input. A changed setting or failed build is a validation failure. |
| Release | Require exact coverage for the declared tree, architectures, and goals. Load one export with two mutually exclusive targets. Check that each target alone is satisfiable and that selecting both is UNSAT. Check deterministic exports, both artifact versions, stable target names, and identical verdicts through Z3, the library, and the CLI. Publish the tested contexts and measured resource use with the results. |
