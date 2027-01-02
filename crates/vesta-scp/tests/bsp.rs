use vesta_card::{der::wrap, Result, Sw};
use vesta_rsp::download::SecureChannel;
use vesta_scp::bsp::{AesKey, Bsp, SoftwareKey};

struct Slot(SoftwareKey);

impl AesKey for Slot {
    fn import(key: &[u8; 16]) -> Result<Self> {
        if key == &[6; 16] {
            return Err(Sw(0x6581));
        }
        SoftwareKey::import(key).map(Self)
    }

    fn cmac(&self, parts: &[&[u8]]) -> Result<[u8; 16]> {
        self.0.cmac(parts)
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<()> {
        self.0.encrypt_block(block)
    }

    fn decrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<()> {
        self.0.decrypt_cbc(iv, data)
    }
}

#[test]
fn failed_mac_key_import_leaves_the_original_channel_usable() {
    let enc = Slot::import(&[2; 16]).unwrap();
    let mac = Slot::import(&[3; 16]).unwrap();
    let mut channel = Bsp::new(enc, mac, [1; 16]);
    let replacement = [
        wrap(0x80, &[4; 16]),
        wrap(0x81, &[5; 16]),
        wrap(0x82, &[6; 16]),
    ]
    .concat();
    assert_eq!(
        channel.replace(&wrap(0xbf26, &replacement)),
        Err(Sw(0x6581))
    );

    // OpenSSL AES-CBC and CMAC for "profile" with the original keys, chain and counter 1.
    let segment = [
        0x86, 0x18, 0xee, 0xa6, 0xf0, 0xb9, 0x4f, 0xf4, 0x38, 0xb0, 0x6b, 0x83, 0xb1, 0xb8, 0x23,
        0xee, 0x17, 0xdc, 0xe7, 0x37, 0x8a, 0x8c, 0xdd, 0x3e, 0xd6, 0x93,
    ];
    assert_eq!(channel.open(&segment, 0x86).unwrap().as_slice(), b"profile");
}
