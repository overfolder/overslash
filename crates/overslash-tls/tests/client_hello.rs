//! What reqwest actually puts on the wire: the first `supported_groups` entry
//! of its ClientHello must be the hybrid post-quantum group.

use overslash_tls::{PREFERRED_KX_GROUP, capture_client_hello_groups, install_default_provider};

#[tokio::test]
async fn reqwest_offers_x25519mlkem768_first() {
    install_default_provider();
    let (port, groups) = capture_client_hello_groups();

    // The capture server never finishes the handshake, so this errors.
    let _ = reqwest::Client::new()
        .get(format!("https://localhost:{port}/"))
        .send()
        .await;

    let groups = groups.join().unwrap();
    assert_eq!(groups.first(), Some(&PREFERRED_KX_GROUP), "{groups:?}");
}
