use super::*;

#[test]
fn parsed_relay_policy_requires_explicit_opt_in_for_all_http_spellings() {
    for raw in [
        "http://relay.example",
        "HTTP://relay.example",
        "hTtP://relay.example",
        " http://relay.example ",
        "http:relay.example",
        "http://localhost:8787",
        "HTTP://127.0.0.1:8787",
        "http://[::1]:8787",
    ] {
        assert!(relay_base_url(raw, false).is_err(), "{raw}");
        let allowed = relay_base_url(raw, true).unwrap();
        assert!(allowed.starts_with("http://"), "{allowed}");
    }
    for raw in ["https://relay.example/", "HTTPS://RELAY.EXAMPLE/"] {
        assert_eq!(relay_base_url(raw, false).unwrap(), "https://relay.example");
    }
    for raw in [
        "not a URL",
        "ftp://relay.example",
        "ws://relay.example",
        "http://",
    ] {
        assert!(relay_base_url(raw, false).is_err(), "{raw}");
        assert!(relay_base_url(raw, true).is_err(), "{raw}");
    }
}

#[test]
fn directory_signed_policy_uses_parsed_scheme_and_loopback_host() {
    for raw in [
        "HTTPS://directory.example",
        "HTTP://LOCALHOST:8787",
        "http://127.8.9.10",
        "http://[::1]:8787",
    ] {
        assert!(directory_signed_url_allowed(raw), "{raw}");
    }
    for raw in [
        " HTTP://directory.example ",
        "http:directory.example",
        "http://localhost.evil.example",
        "http://127.0.0.1.evil.example",
        "http://localhost@remote.example",
        "ftp://localhost",
        "ws://localhost",
        "not a URL",
        "http://",
    ] {
        assert!(!directory_signed_url_allowed(raw), "{raw}");
    }
}
