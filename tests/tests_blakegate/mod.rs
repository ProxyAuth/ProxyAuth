use proxyauth::proto::blakegate::*;

#[test]
fn rewrites_https_to_wss() {
    assert_eq!(
        to_websocket_url("https://blakegate-1.example.com"),
        "wss://blakegate-1.example.com"
    );
}

#[test]
fn rewrites_http_to_ws() {
    assert_eq!(
        to_websocket_url("http://internal.local:9000"),
        "ws://internal.local:9000"
    );
}

#[test]
fn leaves_ws_and_wss_untouched() {
    assert_eq!(
        to_websocket_url("wss://already-ws.example.com"),
        "wss://already-ws.example.com"
    );
    assert_eq!(
        to_websocket_url("ws://already-ws.example.com"),
        "ws://already-ws.example.com"
    );
}

#[test]
fn defaults_schemeless_url_to_wss() {
    assert_eq!(
        to_websocket_url("blakegate.example.com"),
        "wss://blakegate.example.com"
    );
}
