//! What the Valkey TLS client actually puts on the wire. Goes through
//! `Valkey::build`, the path the binaries use, which installs the
//! post-quantum provider for a `rediss://` URL; redis reads the process
//! default.

use overslash_tls::{PREFERRED_KX_GROUP, capture_client_hello_groups};
use overslash_valkey::{Auth, Valkey, Vars};

const VARS: Vars = Vars {
    url: "REDIS_URL",
    password: "REDIS_PASSWORD",
    auth: "REDIS_AUTH",
    ca_cert: "REDIS_CA_CERT",
};

#[tokio::test]
async fn rediss_offers_x25519mlkem768_first() {
    let (port, groups) = capture_client_hello_groups();

    let url = format!("rediss://localhost:{port}/");
    let valkey = Valkey::build(&url, &Auth::None, None, &VARS).unwrap();
    // The capture server never finishes the handshake, so this errors.
    let _ = valkey.client().get_multiplexed_async_connection().await;

    let groups = groups.join().unwrap();
    assert_eq!(groups.first(), Some(&PREFERRED_KX_GROUP), "{groups:?}");
}
