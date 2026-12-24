//! SGP.22 §§5.7.26–29. Device Change and Profile Recovery on the old eUICC.
use super::*;

impl Handler<'_> {
    pub(super) fn verify_dp_response(&mut self, tag: u16, mut body: &[u8]) -> Result<Vec<u8>> {
        let session = std::mem::take(self.session);
        let error = |reason| wrap(tag, &uint(0x81, reason));
        let Some(server) = session
            .profile_server()
            .filter(|_| !session.card_sig.is_empty() && session.ephemeral.is_none())
        else {
            return Ok(error(4));
        };
        let signed = next(&mut body, 0x30)?;
        let signature = next(&mut body, 0x5f37)?;
        end(body)?;
        if verify(
            &server.auth,
            &[signed.raw, &session.card_sig].concat(),
            signature.value,
        )
        .is_err()
        {
            return Ok(error(2));
        }
        let mut fields = signed.value;
        let tx = next(&mut fields, 0x80)?.value;
        if tx != session.tx {
            return Ok(error(5));
        }
        match tag {
            0xbf60 => {
                let mut retry = next(&mut fields, 0xa0)?.value;
                // Validate the DER interval without narrowing to a machine integer.
                unsigned_magnitude(next(&mut retry, 0x80)?.value)?;
                if !(1..=16).contains(&next(&mut retry, 0x81)?.value.len()) {
                    return Err(Sw::DATA);
                }
                end(retry)?;
            }
            0xbf62 => {
                if !matches!(next(&mut fields, 1)?.value, [0] | [0xff]) {
                    return Err(Sw::DATA);
                }
                if !fields.is_empty() {
                    activation_code(next(&mut fields, 0x81)?.value)?;
                }
            }
            _ => return Err(Sw::UNKNOWN),
        }
        end(fields)?;
        Ok(wrap(tag, &wrap(0x80, &[])))
    }
    pub(super) fn prepare_device_change(&mut self, mut body: &[u8]) -> Result<Vec<u8>> {
        let mut session = std::mem::take(self.session);
        let signed = next(&mut body, 0x30)?;
        let signature = next(&mut body, 0x5f37)?;
        let hash = if body.is_empty() {
            None
        } else {
            Some(next(&mut body, 4)?)
        };
        end(body)?;
        let mut fields = signed.value;
        let tx = next(&mut fields, 0x80)?;
        if !(1..=16).contains(&tx.value.len()) {
            return Err(Sw::DATA);
        }
        let Some(server) = session
            .profile_server()
            .filter(|_| !session.card_sig.is_empty() && session.ephemeral.is_none())
        else {
            return Ok(protocol_error(0xbf4d, tx.value, 4));
        };
        if verify(
            &server.auth,
            &[signed.raw, &session.card_sig].concat(),
            signature.value,
        )
        .is_err()
        {
            return Ok(protocol_error(0xbf4d, tx.value, 2));
        }
        if session.tx != tx.value {
            return Ok(protocol_error(0xbf4d, &session.tx, 5));
        }
        let flag = next(&mut fields, 1)?;
        if !matches!((flag.value, hash), ([0], None) | ([0xff], Some(_)))
            || hash.is_some_and(|h| h.value.len() != 32)
        {
            return Err(Sw::DATA);
        }
        if !fields.is_empty() {
            activation_code(next(&mut fields, 0x81)?.value)?;
        }
        end(fields)?;
        let (key, public) = ephemeral(&server.auth)?;
        let signed3 = wrap(
            0x30,
            &[
                tx.raw,
                &wrap(0x5f49, &public),
                hash.map(|h| h.raw).unwrap_or_default(),
            ]
            .concat(),
        );
        let proof = session
            .signer()?
            .sign(&[signed3.as_slice(), signature.raw].concat())?;
        let response = wrap(0xbf4d, &wrap(0xa0, &[signed3.as_slice(), &proof].concat()));
        session.card_sig.clear();
        session.device_change = Some(device_change_encryption::PreparedChange {
            key,
            signature: proof,
        });
        *self.session = session;
        Ok(response)
    }

    pub(super) fn confirm_device_change(
        &mut self,
        card: &mut vesta_card::Card,
        mut body: &[u8],
    ) -> Result<Vec<u8>> {
        let session = std::mem::take(self.session);
        let error = |code| wrap(0xbf4b, &uint(0x81, code));
        let Some((prepared, server)) = session.device_change.as_ref().zip(session.profile_server())
        else {
            return Ok(error(4));
        };
        let signed = next(&mut body, 0x30)?;
        let signature = next(&mut body, 0x5f37)?;
        end(body)?;
        let id = self.identity.ok_or(Sw::CONDITIONS)?;
        if verify(
            &server.auth,
            &[signed.raw, &prepared.signature].concat(),
            signature.value,
        )
        .is_err()
        {
            return Ok(error(2));
        }
        let mut fields = signed.value;
        if next(&mut fields, 0x80)?.value != session.tx {
            return Ok(error(5));
        }
        let mut response = next(&mut fields, 0xa1)?.value;
        end(fields)?;
        let data = take(&mut response)?;
        end(response)?;
        let decrypted;
        let fields = match data.tag {
            0xa0 => data.value,
            0xa1 => {
                decrypted = match prepared.decrypt(data.value, &self.eid) {
                    Ok(plaintext) => plaintext,
                    Err(code) => return Ok(error(code)),
                };
                let mut plaintext = decrypted.as_slice();
                match next(&mut plaintext, 0x30) {
                    Ok(sequence) if plaintext.is_empty() => sequence.value,
                    _ => return Ok(error(7)),
                }
            }
            _ => return Ok(error(7)),
        };
        let Ok(change) = DeviceChange::parse(fields) else {
            return Ok(error(7));
        };
        if change.delete {
            let code = card.delete_for_device_change(change.iccid)?;
            if code == 8 {
                *self.session = session;
            }
            if code != 0 {
                return Ok(error(code.into()));
            }
            ordered_management_notification(
                self.db,
                Some(id),
                change.iccid,
                16,
                change.last_address,
            )
            .map_err(|_| Sw(0x6581))?;
            // Directory synchronization removes the Profile in this transaction.
            // Its configured notifications have already been emitted in DC order.
            sql(clear_subscriptions(self.db, change.iccid))?;
        }
        Ok(wrap(0xbf4b, &wrap(0xa0, fields)))
    }
}

fn activation_code(bytes: &[u8]) -> Result<()> {
    let value = std::str::from_utf8(bytes).map_err(|_| Sw::DATA)?;
    if value.chars().count() > 255 {
        return Err(Sw::DATA);
    }
    Ok(())
}

struct DeviceChange<'a> {
    iccid: &'a [u8; 10],
    delete: bool,
    last_address: Option<&'a str>,
}

impl<'a> DeviceChange<'a> {
    fn parse(mut fields: &'a [u8]) -> Result<Self> {
        let iccid = next(&mut fields, 0x5a)?
            .value
            .try_into()
            .map_err(|_| Sw::DATA)?;
        activation_code(next(&mut fields, 0x80)?.value)?;
        let delete = optional_null(&mut fields, 0x81)?;
        let dc_notification = optional_null(&mut fields, 0x82)?;
        let address = if fields.first() == Some(&0x83) {
            let address =
                std::str::from_utf8(next(&mut fields, 0x83)?.value).map_err(|_| Sw::DATA)?;
            vesta_card::Addresses::validate_name(address)?;
            Some(address)
        } else {
            None
        };
        optional_null(&mut fields, 0x84)?;
        if fields.first() == Some(&0x85) {
            let time = next(&mut fields, 0x85)?.value;
            let utc = time.strip_suffix(b"Z").ok_or(Sw::DATA)?;
            let (seconds, fraction) = utc.split_at_checked(14).ok_or(Sw::DATA)?;
            if !seconds.iter().all(u8::is_ascii_digit)
                || (!fraction.is_empty()
                    && (fraction[0] != b'.'
                        || fraction.len() == 1
                        || fraction.last() == Some(&b'0')
                        || !fraction[1..].iter().all(u8::is_ascii_digit)))
            {
                return Err(Sw::DATA);
            }
            let date = std::str::from_utf8(seconds).map_err(|_| Sw::DATA)?;
            openssl::asn1::Asn1Time::from_str(&format!("{date}Z")).map_err(|_| Sw::DATA)?;
        }
        end(fields)?;
        Ok(Self {
            iccid,
            delete,
            last_address: address.filter(|_| dc_notification),
        })
    }
}

fn optional_null(fields: &mut &[u8], tag: u8) -> Result<bool> {
    if fields.first() != Some(&tag) {
        return Ok(false);
    }
    end(next(fields, tag.into())?.value)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse_eid;
    use crate::host::Host;
    use crate::personalisation::personalise;
    use openssl::{ecdsa::EcdsaSig, pkey::PKey, sha::sha256};
    use vesta_ccid::ReaderCard;

    #[test]
    fn recovery_validity_period_uses_der_generalized_time() {
        let fields = [wrap(0x5a, &[0; 10]), wrap(0x80, b""), wrap(0x84, &[])].concat();
        // X.690 §11.7, including its normative encoding rules for midnight and fractions.
        for (value, valid) in [
            ("19920521000000Z", true),
            ("19920622123421Z", true),
            ("19920722132100.3Z", true),
            ("20000229000000.00000000001Z", true),
            ("19920520240000Z", false),
            ("19920622123421.0Z", false),
            ("19920722132100.30Z", false),
            ("19920722132100,3Z", false),
            ("199207221321Z", false),
            ("19920722132100+0000", false),
            ("21000229000000Z", false),
        ] {
            let input = [fields.as_slice(), &wrap(0x85, value.as_bytes())].concat();
            assert_eq!(DeviceChange::parse(&input).is_ok(), valid, "{value}");
        }
    }

    #[test]
    fn device_change_notification_address_is_a_domain_name() {
        let fields = [wrap(0x5a, &[0; 10]), wrap(0x80, b""), wrap(0x82, &[])].concat();
        for (address, valid) in [("dc.example.", true), ("dc.example/path", false)] {
            let input = [fields.as_slice(), &wrap(0x83, address.as_bytes())].concat();
            let result = DeviceChange::parse(&input);
            if valid {
                assert_eq!(result.unwrap().last_address, Some(address));
            } else {
                assert_eq!(result.err(), Some(Sw::DATA));
            }
        }
    }

    #[test]
    #[ignore = "requires the SGP.26 identity and test Profile in VESTA_TEST_LAB"]
    fn signed_device_change_retries_after_disable_and_orders_delete_notifications() {
        let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
        let path = std::env::temp_dir().join(format!("vesta-dc-{}.db", std::process::id()));
        let eid = parse_eid("89049032123451234512345678901235").unwrap();
        personalise(
            &path,
            eid,
            crate::personalisation::Personalisation {
                factory_tests: &[&lab.join("smdpp-data/upp/VESTA.der")],
                ..Default::default()
            },
        )
        .unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute("UPDATE profiles SET esim_port=0", []).unwrap();
        let iccid: [u8; 10] = db
            .query_row("SELECT iccid FROM profiles", [], |r| r.get(0))
            .unwrap();
        for address in ["a.dc.test", "b.dc.test"] {
            db.execute(
                "INSERT INTO subscriptions VALUES(?,16,?)",
                params![iccid, address],
            )
            .unwrap();
        }
        drop(db);
        let server = Some((lab.join("identity"), "localhost"));
        let identity = server
            .as_ref()
            .map(|(dir, address)| (dir.as_path(), *address));
        let mut host = Host::open(&path, identity).unwrap();
        assert!(!host.power_on().is_empty());
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        let mut select = vec![1, 0xa4, 4, 12, 16];
        select.extend(vesta_card::ISDR);
        assert_eq!(host.transmit(&select), [0x90, 0]);

        if !vesta_card::RSP_V3 {
            assert_eq!(
                host.transmit(&[0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x60, 0, 0]),
                [0x6a, 0x88]
            );
            drop(host);
            std::fs::remove_file(path).unwrap();
            return;
        }
        let exchange = |host: &mut Host, command: Vec<u8>| {
            let mut apdu = vec![0x81, 0xe2, 0x91, 0, command.len().try_into().unwrap()];
            apdu.extend(command);
            apdu.push(0);
            let mut response = host.transmit(&apdu);
            assert!(
                response.ends_with(&[0x90, 0]),
                "command {:02x?} returned {response:x?}",
                &apdu[5..7]
            );
            response.truncate(response.len() - 2);
            response
        };
        let tx = [1, 2, 3];
        let sig1 = wrap(0x5f37, &[0x43; 64]);
        let authenticate = |host: &mut Host| {
            host.session = Session {
                port: Some(0),
                tx: tx.into(),
                card_sig: sig1.clone(),
                authenticated: Some(Authenticated::primary(host.id.as_ref().unwrap())),
                ..Session::default()
            };
        };
        let pem = std::fs::read(lab.join("smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"))
            .unwrap();
        let key = PKey::private_key_from_pem(&pem).unwrap().ec_key().unwrap();
        let sign = |object: &[u8], prev: &[u8]| {
            let s = EcdsaSig::sign(&sha256(&[object, prev].concat()), &key).unwrap();
            wrap(
                0x5f37,
                &[
                    s.r().to_vec_padded(32).unwrap(),
                    s.s().to_vec_padded(32).unwrap(),
                ]
                .concat(),
            )
        };
        // §§5.7.28–29 end the authenticated session after verifying the response.
        // The retry interval is ASN.1 INTEGER with no maximum size.
        let retry = wrap(
            0xa0,
            &[wrap(0x80, &[1; 12]), wrap(0x81, &[0xab; 16])].concat(),
        );
        let recovery = [wrap(1, &[0]), wrap(0x81, b"")].concat();
        for (tag, fields) in [(0xbf60, retry), (0xbf62, recovery)] {
            authenticate(&mut host);
            let signed = wrap(0x30, &[wrap(0x80, &tx), fields].concat());
            let signature = sign(&signed, &sig1);
            let request = wrap(tag, &[signed, signature].concat());
            assert_eq!(
                exchange(&mut host, request.clone()),
                wrap(tag, &wrap(0x80, &[]))
            );
            assert_eq!(exchange(&mut host, request), wrap(tag, &uint(0x81, 4)));
        }
        let signed4 = wrap(0x30, &[wrap(0x80, &tx), wrap(1, &[0xff])].concat());
        let proof4 = sign(&signed4, &sig1);
        let cc = wrap(4, &[9; 32]);
        let prepare = wrap(
            0xbf4d,
            &[signed4.clone(), proof4.clone(), cc.clone()].concat(),
        );
        assert_eq!(
            exchange(&mut host, prepare.clone()),
            protocol_error(0xbf4d, &tx, 4)
        );
        authenticate(&mut host);
        let wrong = wrap(
            0xbf4d,
            &[signed4, wrap(0x5f37, &[0; 64]), cc.clone()].concat(),
        );
        assert_eq!(exchange(&mut host, wrong), protocol_error(0xbf4d, &tx, 2));
        assert_eq!(
            exchange(&mut host, prepare.clone()),
            protocol_error(0xbf4d, &tx, 4)
        );
        authenticate(&mut host);
        let other_tx = [4, 5, 6];
        let other_signed = wrap(0x30, &[wrap(0x80, &other_tx), wrap(1, &[0])].concat());
        let other_signature = sign(&other_signed, &sig1);
        let other_request = wrap(0xbf4d, &[other_signed, other_signature].concat());
        // §5.7.26 returns the AuthenticateServer transaction ID on a mismatch.
        assert_eq!(
            exchange(&mut host, other_request),
            protocol_error(0xbf4d, &tx, 5)
        );
        assert_eq!(
            exchange(&mut host, prepare.clone()),
            protocol_error(0xbf4d, &tx, 4)
        );
        authenticate(&mut host);
        let response = exchange(&mut host, prepare);
        let mut body = next(&mut response.as_slice(), 0xbf4d).unwrap().value;
        let mut success = next(&mut body, 0xa0).unwrap().value;
        let signed3 = next(&mut success, 0x30).unwrap();
        let mut fields = signed3.value;
        assert_eq!(next(&mut fields, 0x80).unwrap().value, tx);
        assert_eq!(next(&mut fields, 0x5f49).unwrap().value.len(), 65);
        assert_eq!(fields, cc);
        let proof3 = next(&mut success, 0x5f37).unwrap();
        verify(
            &host.id.as_ref().unwrap().signers.primary().euicc,
            &[signed3.raw, &proof4].concat(),
            proof3.value,
        )
        .unwrap();
        let data = wrap(
            0xa0,
            &[
                wrap(0x5a, &iccid),
                wrap(0x80, b"test-activation"),
                wrap(0x81, &[]),
                wrap(0x82, &[]),
                wrap(0x83, b"A.DC.TEST."),
                wrap(0x84, &[]),
                wrap(0x85, b"20321231235959.00000000001Z"),
            ]
            .concat(),
        );
        let signed5 = wrap(0x30, &[wrap(0x80, &tx), wrap(0xa1, &data)].concat());
        let request = wrap(
            0xbf4b,
            &[signed5.clone(), sign(&signed5, proof3.raw)].concat(),
        );
        assert_eq!(
            exchange(&mut host, request.clone()),
            wrap(0xbf4b, &uint(0x81, 8))
        );
        assert_eq!(host.card.profiles().len(), 1);
        assert!(host.card.profiles()[0].enabled);
        assert_eq!(
            host.db
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM subscriptions WHERE iccid=?),
                    (SELECT COUNT(*) FROM notifications)",
                    [iccid],
                    |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)),
                )
                .unwrap(),
            (2, 0)
        );
        let disable = wrap(
            0xbf32,
            &[wrap(0xa0, &wrap(0x5a, &iccid)), wrap(0x81, &[0])].concat(),
        );
        assert_eq!(exchange(&mut host, disable), wrap(0xbf32, &uint(0x80, 0)));
        assert_eq!(exchange(&mut host, request.clone()), wrap(0xbf4b, &data));
        assert_eq!(exchange(&mut host, request), wrap(0xbf4b, &uint(0x81, 4)));
        drop(host);

        let host = Host::open(&path, identity).unwrap();
        assert!(host.card.profiles().is_empty());
        let notifications = host
            .db
            .prepare("SELECT result FROM notifications ORDER BY seq")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(notifications.len(), 2);
        let identity_dir = lab.join("identity");
        let certificates = [
            std::fs::read(identity_dir.join("euicc.der")).unwrap(),
            std::fs::read(identity_dir.join("eum.der")).unwrap(),
        ]
        .concat();
        for (notice, (sequence, expected)) in notifications
            .iter()
            .zip([(1, b"b.dc.test"), (2, b"a.dc.test")])
        {
            let mut signed = crate::der::single(notice, 0x30).unwrap();
            let meta = next(&mut signed, 0xbf2f).unwrap();
            verify(
                &host.id.as_ref().unwrap().signers.primary().euicc,
                meta.raw,
                next(&mut signed, 0x5f37).unwrap().value,
            )
            .unwrap();
            assert_eq!(signed, certificates);
            let mut fields = meta.value;
            assert_eq!(next(&mut fields, 0x80).unwrap().value, [sequence]);
            assert_eq!(next(&mut fields, 0x81).unwrap().value, [4, 16]);
            assert_eq!(next(&mut fields, 0x0c).unwrap().value, expected);
            assert_eq!(next(&mut fields, 0x5a).unwrap().value, iccid);
            end(fields).unwrap();
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
