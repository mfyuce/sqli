// build.rs
use std::{env, fs, path::{ PathBuf}};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Proje kökü (mutlak)
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);

    // Dışarıdan override edilebilir
    println!("cargo:rerun-if-env-changed=BLOOM_PROTO");
    let proto_rel = env::var("BLOOM_PROTO")
        .unwrap_or_else(|_| "proto/maya_jwt_bloom.proto".to_string());

    // .proto dosyasının mutlak yolu
    let proto_path = manifest_dir.join(&proto_rel);

    // Dosya yoksa uyarı verip çık (crate’in geri kalanı derlensin)
    if !proto_path.exists() {
        println!("cargo:warning=Skipping gRPC codegen; missing {}", proto_path.display());
        // Yine de klasörü izle ki dosya eklenince tetiklensin
        println!("cargo:rerun-if-changed={}", manifest_dir.join("proto").display());
        return Ok(());
    }

    // Include path: .proto’nun bulunduğu KLASÖR (mutlak!)
    let proto_dir = proto_path.parent().unwrap().to_path_buf();

    // Değişiklikleri izle
    println!("cargo:rerun-if-changed={}", proto_path.display());
    println!("cargo:rerun-if-changed={}", proto_dir.display());

    // Çıktı klasörü
    let out_dir = manifest_dir.join("src/pb");
    fs::create_dir_all(&out_dir)?;

    // (İsteğe bağlı) vendored protoc kullanmak istersen Cargo.toml’a
    // protoc-bin-vendored = "3" ekleyip aşağıyı aç:
    // std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path().unwrap());

    tonic_build::configure()
        .build_server(true)
        .out_dir(&out_dir)
        .compile_protos(
            &[proto_path.as_path()],     // <- &Path
            &[proto_dir.as_path()],      // <- &Path (mutlak ve exact prefix)
        )?;                              // <- unwrap yok

    Ok(())
}
