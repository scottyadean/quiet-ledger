// Compile proto/ql.proto with protox (pure Rust), so building does not
// require protoc to be installed.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/ql.proto");
    let fds = protox::compile(["proto/ql.proto"], ["proto"])?;
    tonic_prost_build::configure().build_client(true).build_server(true).compile_fds(fds)?;
    Ok(())
}
