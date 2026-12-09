use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    for file in ["ui.rc", "app.manifest"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let sdk = PathBuf::from(env::var_os("ProgramFiles(x86)").expect("Windows SDK required"))
        .join("Windows Kits/10/bin");
    let mut compilers: Vec<_> = fs::read_dir(sdk)
        .expect("Windows SDK required")
        .filter_map(|entry| entry.ok().map(|entry| entry.path().join("x64/rc.exe")))
        .filter(|path| path.is_file())
        .collect();
    compilers.sort();
    let resource = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("ui.res");
    let compiler = compilers.last().expect("Windows SDK rc.exe required");
    let version = compiler.parent().unwrap().parent().unwrap();
    let include = version
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("Include")
        .join(version.file_name().unwrap());
    let status = Command::new(compiler)
        .arg("/nologo")
        .arg("/I")
        .arg(include.join("um"))
        .arg("/I")
        .arg(include.join("shared"))
        .arg("/fo")
        .arg(&resource)
        .arg("ui.rc")
        .status()
        .expect("Start resource compiler");
    assert!(status.success(), "Resource compilation failed");
    println!("cargo:rustc-link-arg-bin=puncfix={}", resource.display());
    println!("cargo:rustc-link-arg-bin=puncfix=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bin=puncfix=/MANIFESTUAC:NO");
    let manifest = env::current_dir().unwrap().join("app.manifest");
    println!(
        "cargo:rustc-link-arg-bin=puncfix=/MANIFESTINPUT:{}",
        manifest.display()
    );
}
