// SPDX-License-Identifier: GPL-2.0

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Encode Linux Kbuild object selection as standalone SMT-LIB 2"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encode a Kbuild directory and the directories it selects.
    #[command(
        after_long_help = "Encode the Linux MCTP directory with this command.\n  makeconfirm encode --linux ~/research/linux --kbuild drivers/net/mctp --output-smt-lib kbuild.smt2\n\nThe model contains object selection conditions for the specified entries. It uses in-tree paths and scalar CONFIG_ inputs. A source entry identifies the direct compiler input. Unsupported rules and expressions cause the export to stop."
    )]
    Encode {
        /// Linux source tree.
        #[arg(long)]
        linux: PathBuf,
        /// Entry directory or Kbuild file, relative to the tree. Repeat to include several entries
        /// in one model. Analysis assumes each entry is reached. Defaults to the tree root.
        #[arg(long)]
        kbuild: Vec<PathBuf>,
        /// Kernel ARCH. Defaults to $ARCH or the native kernel architecture.
        #[arg(long)]
        arch: Option<String>,
        /// Build goal for the entry directory.
        #[arg(long, default_value = "all", value_parser = ["all"])]
        goal: String,
        /// SMT-LIB file to write. Use - for standard output.
        #[arg(long, default_value = "kbuild.smt2")]
        output_smt_lib: PathBuf,
    },
}

fn run(command: Command) -> Result<(), String> {
    let Command::Encode {
        linux,
        kbuild,
        arch,
        goal: _,
        output_smt_lib,
    } = command;
    let arch = arch
        .or_else(|| std::env::var("ARCH").ok())
        .unwrap_or_else(|| {
            match std::env::consts::ARCH {
                "x86_64" | "x86" => "x86",
                "aarch64" => "arm64",
                "powerpc64" => "powerpc",
                "riscv64" | "riscv32" => "riscv",
                "s390x" => "s390",
                "loongarch64" => "loongarch",
                a => a,
            }
            .into()
        });
    let model = makeconfirm::encode(&linux, &kbuild, &arch)
        .map_err(|e| format!("incomplete Kbuild model: {e}"))?;
    if output_smt_lib == Path::new("-") {
        return io::stdout()
            .lock()
            .write_all(model.as_bytes())
            .map_err(|e| e.to_string());
    }
    let parent = output_smt_lib
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let save = || -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(model.as_bytes())?;
        file.persist(&output_smt_lib)?;
        Ok(())
    };
    save().map_err(|e| format!("{}: {e}", output_smt_lib.display()))
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("makeconfirm: {e}");
            ExitCode::FAILURE
        }
    }
}
