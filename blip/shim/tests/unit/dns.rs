use super::nameservers;

#[test]
fn writes_nameservers() {
    assert_eq!(
        nameservers("1.1.1.1,8.8.8.8"),
        "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
    );
    assert_eq!(nameservers(""), "");
    assert_eq!(nameservers("1.1.1.1,,"), "nameserver 1.1.1.1\n");
}
