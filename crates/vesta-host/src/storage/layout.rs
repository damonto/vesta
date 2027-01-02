use super::{
    fields::Field,
    records::{validate_types, Definition, FieldKind, Reference},
};

macro_rules! table {
    ($name:ident, $space:literal, [$($field:literal: $kind:ident),*],
     key $primary:expr, $serial:expr, unique $unique:expr, owners [$(
         ($parent:literal, $local:expr, $target:expr, $cascade:literal)
     ),*], defaults $defaults:expr, check |$row:ident| $valid:expr) => {
        pub(super) static $name: Definition = Definition {
            name: $space, fields: &[$($field),*], primary: $primary, serial: $serial,
            unique: $unique, references: &[$(Reference { owner: $parent,
                fields: $local, target: $target, cascade: $cascade }),*],
            defaults: $defaults,
            validate: |$row| {
                validate_types($row, &[$(($field, table!(@kind $kind), table!(@required $kind))),*])?;
                if $valid { Ok(()) } else { Err(concat!("invalid ", $space, " record").into()) }
            },
        };
    };
    (@required MaybeInteger) => {false};
    (@required MaybeBytes) => {false};
    (@required MaybeText) => {false};
    (@required $kind:ident) => {true};
    (@kind MaybeInteger) => {FieldKind::Integer};
    (@kind MaybeBytes) => {FieldKind::Bytes};
    (@kind MaybeText) => {FieldKind::Text};
    (@kind $kind:ident) => {FieldKind::$kind};
}

table!(AKA_SEQUENCE, "aka_sequence",
    ["iccid": Bytes, "aid": Bytes, "sequence": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["sequence"].size()? == 192
);

table!(AKA_USES, "aka_uses",
    ["iccid": Bytes, "uses": Integer],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["uses"].number()? >= 0
);

table!(APPLET_FIELDS, "applet_fields",
    ["iccid": Bytes, "aid": Bytes, "fields": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(APPLICATION_HISTORY, "application_history",
    ["iccid": Bytes, "aid": Bytes, "position": Integer],
    key &["iccid", "aid"], None, unique &[&["iccid", "position"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(ARA_ABSENT_MASTERS, "ara_absent_masters",
    ["iccid": Bytes],
    key &["iccid"], None, unique &[],
    owners [("ara_policy", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(ARA_CLIENT_KEYS, "ara_client_keys",
    ["iccid": Bytes, "aid": Bytes, "keyset": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("ara_clients", &["iccid", "aid"], &["iccid", "aid"], true)],
    defaults |_| {},
    check |row| matches!(row["keyset"].size()?, 48 | 72 | 96)
);

table!(ARA_CLIENT_REGISTRY, "ara_client_registry",
    ["iccid": Bytes, "aid": Bytes, "domain": MaybeBytes, "locked": Integer],
    key &["iccid", "aid"], None, unique &[],
    owners [("ara_clients", &["iccid", "aid"], &["iccid", "aid"], true)],
    defaults |_| {},
    check |row| (row["domain"] == Field::Absent || (5..=16).contains(&row["domain"].size()?)) &&
        matches!(row["locked"], Field::Integer(0 | 1))
);

table!(ARA_CLIENTS, "ara_clients",
    ["iccid": Bytes, "aid": Bytes, "records": Bytes, "registered": Integer],
    key &["iccid", "aid"], None, unique &[],
    owners [("ara_policy", &["iccid"], &["iccid"], true)],
    defaults |row| { row["registered"] = Field::Integer(0); },
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (row["records"].size()? <= 65535) &&
        matches!(row["registered"], Field::Integer(0 | 1))
);

table!(ARA_KEYS, "ara_keys",
    ["iccid": Bytes, "keyset": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["keyset"].size()?, 48 | 72 | 96)
);

table!(ARA_POLICY, "ara_policy",
    ["iccid": Bytes, "records": Bytes, "refresh": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["refresh"].size()? == 8
);

table!(CARD, "card",
    ["eid": Bytes, "seq": Integer, "cold_atr_history": Bytes, "mep_mode": MaybeInteger],
    key &["rowid"], None, unique &[],
    owners [],
    defaults |row| { row["seq"] = Field::Integer(0); row["cold_atr_history"] = Field::Bytes(Vec::new()); },
    check |row| (row["eid"].size()? == 16) &&
        (row["cold_atr_history"].size()? <= 15) &&
        (row["mep_mode"] == Field::Absent || matches!(row["mep_mode"], Field::Integer(1..=3)))
);

table!(CARD_ARA_POLICY, "card_ara_policy",
    ["slot": Integer, "records": Bytes, "refresh": Bytes],
    key &["slot"], None, unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (row["records"].size()? <= 65535) &&
        (row["refresh"].size()? == 8)
);

table!(CARD_PORTS, "card_ports",
    ["port": Integer, "prior_operational": MaybeBytes, "pending_iccid": MaybeBytes, "pending_enable": MaybeInteger, "terminated": Integer],
    key &["port"], Some("port"), unique &[],
    owners [],
    defaults |row| { row["terminated"] = Field::Integer(0); },
    check |row| ((row["pending_enable"] == Field::Absent) == (row["pending_iccid"] == Field::Absent)) &&
        (0..=31).contains(&row["port"].number()?) &&
        (row["pending_enable"] == Field::Absent || matches!(row["pending_enable"], Field::Integer(0 | 1))) &&
        matches!(row["terminated"], Field::Integer(0 | 1))
);

table!(CAT_CB_PARTS, "cat_cb_parts",
    ["iccid": Bytes, "aid": Bytes, "header": Bytes, "seq": Integer, "total": Integer, "data": Bytes, "received": Integer],
    key &["iccid", "aid", "header", "seq"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["header"].size()? == 5) &&
        (row["data"].size()? == 82)
);

table!(CAT_CDMA_SMS, "cat_cdma_sms",
    ["iccid": Bytes, "aid": Bytes, "envelope": Integer, "tpdu": Bytes],
    key &["iccid", "aid", "envelope"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        matches!(row["envelope"], Field::Integer(209 | 210)) &&
        (1..=65535).contains(&row["tpdu"].size()?)
);

table!(CAT_CELL_BROADCAST, "cat_cell_broadcast",
    ["iccid": Bytes, "aid": Bytes, "page": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["page"].size()? == 88
);

table!(CAT_FILE_UPDATES, "cat_file_updates",
    ["port": Integer, "channel": Integer, "iccid": Bytes, "aid": Bytes, "path": Bytes, "tag": Bytes],
    key &["port", "channel"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (0..=19).contains(&row["channel"].number()?)
);

table!(CAT_MMS_NOTIFICATIONS, "cat_mms_notifications",
    ["iccid": Bytes, "aid": Bytes, "complete": Integer, "data": Bytes],
    key &["iccid", "aid", "complete"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["complete"], Field::Integer(0 | 1)) &&
        (1..=65535).contains(&row["data"].size()?)
);

table!(CAT_MMS_TRANSFERS, "cat_mms_transfers",
    ["iccid": Bytes, "aid": Bytes, "path": Bytes, "identifier": Bytes, "submission": Integer, "complete": Integer, "data": Bytes],
    key &["iccid", "aid", "path", "identifier", "submission", "complete"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["submission"], Field::Integer(0 | 1)) &&
        matches!(row["complete"], Field::Integer(0 | 1)) &&
        (row["data"].size()? <= 65535)
);

table!(CAT_PROSE_ATTEMPTS, "cat_prose_attempts",
    ["report": Integer, "retry_after": Integer],
    key &["report"], Some("report"), unique &[],
    owners [("cat_prose_reports", &["report"], &["id"], true)],
    defaults |_| {},
    check |row| true
);

table!(CAT_PROSE_REPORTS, "cat_prose_reports",
    ["id": Integer, "iccid": Bytes, "aid": Bytes, "server": Bytes, "transaction_id": MaybeInteger, "data": Bytes],
    key &["id"], Some("id"), unique &[&["iccid", "aid", "server"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["transaction_id"] == Field::Absent || (0..=255).contains(&row["transaction_id"].number()?)) &&
        (1..=65535).contains(&row["data"].size()?)
);

table!(CAT_SMS_ASSEMBLED, "cat_sms_assembled",
    ["iccid": Bytes, "aid": Bytes, "sender": Bytes, "pid": Integer, "dcs": Integer, "data": Bytes, "user_header": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |row| { row["user_header"] = Field::Bytes(Vec::new()); },
    check |row| true
);

table!(CAT_SMS_PARTS, "cat_sms_parts",
    ["iccid": Bytes, "aid": Bytes, "sender": Bytes, "ref": Integer, "seq": Integer, "total": Integer, "pid": Integer, "dcs": Integer, "data": Bytes, "received": Integer, "secured": Integer],
    key &["iccid", "aid", "sender", "ref", "seq"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |row| { row["secured"] = Field::Integer(0); },
    check |row| true
);

table!(CAT_SMS_PP, "cat_sms_pp",
    ["iccid": Bytes, "aid": Bytes, "envelope": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["envelope"].size()? <= 255
);

table!(CONFIGURED_DP, "configured_dp",
    ["slot": Integer, "address": Text, "allowed_ci": MaybeBytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (row["allowed_ci"] == Field::Absent || (row["allowed_ci"].size()? == 20))
);

table!(CSIM_A_KEY, "csim_a_key",
    ["iccid": Bytes, "aid": Bytes, "a_key": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["a_key"], Field::Bytes(_)) && (row["a_key"].size()? == 8))
);

table!(CSIM_AKA_BINDING, "csim_aka_binding",
    ["iccid": Bytes, "aid": Bytes, "purpose": Text, "owner_aid": Bytes],
    key &["iccid", "aid", "purpose"], None, unique &[&["iccid", "owner_aid"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["aid"], Field::Bytes(_)) && (5..=16).contains(&row["aid"].size()?)) &&
        matches!(&row["purpose"], Field::Text(value) if matches!(value.as_str(), "ehrpd" | "ims")) &&
        (matches!(row["owner_aid"], Field::Bytes(_)) && (5..=16).contains(&row["owner_aid"].size()?))
);

table!(CSIM_BAK, "csim_bak",
    ["iccid": Bytes, "aid": Bytes, "fid": Integer, "metadata": Bytes, "key": Bytes],
    key &["iccid", "aid", "fid", "metadata"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["aid"], Field::Bytes(_)) && (5..=16).contains(&row["aid"].size()?)) &&
        matches!(row["fid"], Field::Integer(28515 | 28516)) &&
        (matches!(row["metadata"], Field::Bytes(_)) && (10..=12).contains(&row["metadata"].size()?)) &&
        (matches!(row["key"], Field::Bytes(_)) && (row["key"].size()? == 16))
);

table!(CSIM_EHRPD, "csim_ehrpd",
    ["iccid": Bytes, "aid": Bytes, "root_key": MaybeBytes, "operator": MaybeBytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["root_key"] != Field::Absent || row["operator"] != Field::Absent) &&
        (matches!(row["aid"], Field::Bytes(_)) && (5..=16).contains(&row["aid"].size()?)) &&
        (row["root_key"] == Field::Absent || (matches!(row["root_key"], Field::Bytes(_)) && (row["root_key"] == Field::Absent || (row["root_key"].size()? == 16)))) &&
        (row["operator"] == Field::Absent || ((matches!(row["operator"], Field::Bytes(_)) && (row["operator"] == Field::Absent || (row["operator"].size()? == 17))) && matches!(row["operator"].as_blob()?.get(16..).unwrap_or_default(), [0] | [128])))
);

table!(CSIM_OTASP_PASSWORD, "csim_otasp_password",
    ["iccid": Bytes, "aid": Bytes, "password": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["password"], Field::Bytes(_)) && (row["password"].size()? == 16))
);

table!(CSIM_PACKET_DATA, "csim_packet_data",
    ["iccid": Bytes, "aid": Bytes, "block_id": Integer, "data": Bytes],
    key &["iccid", "aid", "block_id"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["aid"], Field::Bytes(_)) && (5..=16).contains(&row["aid"].size()?)) &&
        matches!(row["block_id"], Field::Integer(9 | 10 | 12)) &&
        (matches!(row["data"], Field::Bytes(_)) && (1..=253).contains(&row["data"].size()?))
);

table!(CSIM_ROOT_KEY, "csim_root_key",
    ["iccid": Bytes, "owner_aid": Bytes, "root_key": Bytes],
    key &["iccid", "owner_aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["root_key"], Field::Bytes(_)) && (row["root_key"].size()? == 16))
);

table!(CSIM_SERVICE_KEY, "csim_service_key",
    ["iccid": Bytes, "aid": Bytes, "service": Integer, "service_key": Bytes, "wlan_sqn": MaybeBytes],
    key &["iccid", "aid", "service"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["service"], Field::Integer(32 | 64 | 128)) &&
        (matches!(row["service_key"], Field::Bytes(_)) && (row["service_key"].size()? == 16)) &&
        ((((row["service"].number()? == 32) && matches!(row["wlan_sqn"], Field::Bytes(_))) && (row["wlan_sqn"] == Field::Absent || (row["wlan_sqn"].size()? == 6))) || ((row["service"].number()? != 32) && row["wlan_sqn"] == Field::Absent))
);

table!(CSIM_SSD, "csim_ssd",
    ["iccid": Bytes, "aid": Bytes, "ssd": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["ssd"], Field::Bytes(_)) && (row["ssd"].size()? == 16))
);

table!(CSIM_UAK, "csim_uak",
    ["iccid": Bytes, "aid": Bytes, "family": Bytes, "key": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["aid"], Field::Bytes(_)) && (5..=16).contains(&row["aid"].size()?)) &&
        (matches!(row["family"], Field::Bytes(_)) && (row["family"].size()? == 4)) &&
        (matches!(row["key"], Field::Bytes(_)) && (row["key"].size()? == 16))
);

table!(CSIM_WLAN, "csim_wlan",
    ["iccid": Bytes, "aid": Bytes, "k": Bytes, "opc": Bytes, "sqn": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["k"].size()? == 16) &&
        (row["opc"].size()? == 16) &&
        (row["sqn"].size()? == 6)
);

table!(DOMAIN_KEY_ALLOCATIONS, "domain_key_allocations",
    ["iccid": Bytes, "aid": Bytes, "bytes": Integer],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (1..=4294967295).contains(&row["bytes"].number()?)
);

table!(DOMAIN_RECEIPT_COUNTERS, "domain_receipt_counters",
    ["iccid": Bytes, "aid": Bytes, "value": Integer],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (1..=65535).contains(&row["value"].number()?)
);

table!(EAP_SIM_STATE, "eap_sim_state",
    ["iccid": Bytes, "aid": Bytes, "df": Integer, "key_reference": Integer, "permanent": Bytes, "pseudonym": MaybeBytes, "reauth_identity": MaybeBytes, "master_key": MaybeBytes, "counter": MaybeInteger],
    key &["iccid", "aid", "df", "key_reference"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (((row["reauth_identity"] == Field::Absent) == (row["master_key"] == Field::Absent)) && ((row["master_key"] == Field::Absent) == (row["counter"] == Field::Absent))) &&
        (row["master_key"] == Field::Absent || (row["master_key"].size()? == 20)) &&
        (row["counter"] == Field::Absent || (0..=65535).contains(&row["counter"].number()?))
);

table!(EUM_INFO, "eum_info",
    ["slot": Integer, "additional_info": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (matches!(row["additional_info"], Field::Bytes(_)) && (row["additional_info"].size()? <= 32))
);

table!(FACTORY_CERTIFICATION, "factory_certification",
    ["slot": Integer, "platform_label": Text, "discovery_url": Text],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| row["slot"].number()? == 1
);

table!(FACTORY_DP, "factory_dp",
    ["slot": Integer, "address": Text, "allowed_ci": MaybeBytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (row["address"].size()? > 0) &&
        (row["allowed_ci"] == Field::Absent || (row["allowed_ci"].size()? == 20))
);

table!(FACTORY_ENV_CLASSES, "factory_env_classes",
    ["slot": Integer, "value": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (matches!(row["value"], Field::Bytes(_)) && (1..=65535).contains(&row["value"].size()?))
);

table!(FACTORY_PP, "factory_pp",
    ["slot": Integer, "version": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (matches!(row["version"], Field::Bytes(_)) && (row["version"].size()? == 3))
);

table!(FACTORY_RAT, "factory_rat",
    ["slot": Integer, "der": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| row["slot"].number()? == 1
);

table!(FACTORY_SAS, "factory_sas",
    ["slot": Integer, "number": Text],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| row["slot"].number()? == 1
);

table!(FACTORY_TEST_PROFILES, "factory_test_profiles",
    ["iccid": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(FACTORY_TRE, "factory_tre",
    ["slot": Integer, "product_reference": MaybeText, "remote_memory": Integer],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["product_reference"] != Field::Absent || (row["remote_memory"].number()? == 0)) &&
        (row["slot"].number()? == 1) &&
        matches!(row["remote_memory"], Field::Integer(0 | 1))
);

table!(FACTORY_UMPC, "factory_umpc",
    ["slot": Integer, "value": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (matches!(row["value"], Field::Bytes(_)) && (row["value"].size()? == 5))
);

table!(GBA_APPLET_KEY, "gba_applet_key",
    ["parent": Integer, "endpoint": Bytes],
    key &["parent"], Some("parent"), unique &[],
    owners [("gba_local_key", &["parent"], &["last_use"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["endpoint"].size()?)
);

table!(GBA_BOOTSTRAP, "gba_bootstrap",
    ["iccid": Bytes, "aid": Bytes, "rand": Bytes, "ks": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["rand"].size()? == 16) &&
        (row["ks"].size()? == 32)
);

table!(GBA_LOCAL_KEY, "gba_local_key",
    ["last_use": Integer, "iccid": Bytes, "aid": Bytes, "identifier": Bytes, "key": Bytes, "counter_limit": Bytes],
    key &["last_use"], Some("last_use"), unique &[&["iccid", "aid", "identifier"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["key"].size()? == 32) &&
        (row["counter_limit"].size()? == 16)
);

table!(GBA_LOCAL_POLICY, "gba_local_policy",
    ["singleton": Integer, "slots": Integer],
    key &["singleton"], Some("singleton"), unique &[],
    owners [],
    defaults |row| { row["slots"] = Field::Integer(8); },
    check |row| (row["singleton"].number()? == 1) &&
        (1..=255).contains(&row["slots"].number()?)
);

table!(GBA_LOCAL_RULE, "gba_local_rule",
    ["terminal": Bytes, "terminal_app": Bytes, "card_app": Bytes],
    key &["terminal", "terminal_app", "card_app"], None, unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["terminal"].size()? <= 10) &&
        (row["terminal_app"].size()? <= 32) &&
        (row["card_app"].size()? <= 16)
);

table!(GBA_MASTER_SA, "gba_master_sa",
    ["id": Bytes, "parent": Integer, "endpoint": Bytes, "connections": Integer],
    key &["id"], None, unique &[],
    owners [("gba_local_key", &["parent"], &["last_use"], true)],
    defaults |_| {},
    check |row| (row["id"].size()? == 16) &&
        (1..=16).contains(&row["endpoint"].size()?) &&
        (0..=4294967295).contains(&row["connections"].number()?)
);

table!(GBA_NAF, "gba_naf",
    ["last_use": Integer, "iccid": Bytes, "aid": Bytes, "record": Integer, "naf": Bytes, "btid": Bytes, "internal_key": Bytes],
    key &["last_use"], Some("last_use"), unique &[&["iccid", "aid", "record"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (1..=254).contains(&row["record"].number()?) &&
        (row["internal_key"].size()? == 32)
);

table!(GBA_RETIRED_ENDPOINT_KEY, "gba_retired_endpoint_key",
    ["parent": Integer],
    key &["parent"], Some("parent"), unique &[],
    owners [("gba_local_key", &["parent"], &["last_use"], true)],
    defaults |_| {},
    check |row| true
);

table!(GP_RECORDS, "gp_records",
    ["iccid": Bytes, "position": Integer, "fields": Bytes],
    key &["iccid", "position"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["position"].number()? >= 0) &&
        (row["fields"].size()? > 0)
);

table!(MBMS_SERVICE, "mbms_service",
    ["iccid": Bytes, "aid": Bytes, "domain": Bytes, "id": Bytes, "slot": Integer, "key": Bytes, "rand": Bytes, "lower_seq": Integer, "upper_seq": Integer, "streaming": Integer, "stamp": MaybeInteger],
    key &["iccid", "aid", "domain", "id"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["domain"].size()? == 3) &&
        (row["id"].size()? == 4)
);

table!(MBMS_USER, "mbms_user",
    ["iccid": Bytes, "aid": Bytes, "idi": Bytes, "idr": Bytes, "slot": Integer, "key": Bytes, "stamp": Integer],
    key &["iccid", "aid", "idi"], None, unique &[&["iccid", "aid", "slot"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["key"].size()? == 32
);

table!(NOTIFICATIONS, "notifications",
    ["seq": Integer, "event": Integer, "metadata": Bytes, "result": Bytes],
    key &["seq"], Some("seq"), unique &[],
    owners [],
    defaults |_| {},
    check |row| true
);

table!(PACKAGE_STATIC_FIELDS, "package_static_fields",
    ["iccid": Bytes, "aid": Bytes, "fields": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PENDING_MEMORY_RESET, "pending_memory_reset",
    ["slot": Integer, "port": Integer, "mask": Integer],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (0..=31).contains(&row["port"].number()?) &&
        ((0..=248).contains(&row["mask"].number()?) && ((row["mask"].number()? & 7) == 0))
);

table!(PIN_STATE, "pin_state",
    ["iccid": Bytes, "state": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

// Keep the original on-disk name for both BF76 encodings.
table!(PROFILE_BF76, "profile_android_carrier_rules",
    ["iccid": Bytes, "records": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["records"], Field::Bytes(_)) && (row["records"].size()? <= 65535))
);

table!(PROFILE_BER_LIMITS, "profile_ber_limits",
    ["iccid": Bytes, "parent": Bytes, "fid": Integer, "reserved": Integer, "maximum": MaybeInteger],
    key &["iccid", "parent", "fid"], None, unique &[],
    owners [("profile_files", &["iccid", "parent", "fid"], &["iccid", "parent", "fid"], true)],
    defaults |_| {},
    check |row| (0..=65535).contains(&row["reserved"].number()?) &&
        (row["maximum"] == Field::Absent || (0..=65535).contains(&row["maximum"].number()?))
);

table!(PROFILE_DEVICE_CHANGE_CONFIGURATION, "profile_device_change_configuration",
    ["iccid": Bytes, "configuration": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_DP_DATA, "profile_dp_data",
    ["iccid": Bytes, "data": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=128).contains(&row["data"].size()?)
);

table!(PROFILE_EMPTY_NOTIFICATION_CONFIG, "profile_empty_notification_config",
    ["iccid": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_ENTERPRISE_CONFIGURATION, "profile_enterprise_configuration",
    ["iccid": Bytes, "configuration": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_FILE_SIZES, "profile_file_sizes",
    ["iccid": Bytes, "parent": Bytes, "fid": Integer, "size": Integer],
    key &["iccid", "parent", "fid"], None, unique &[],
    owners [("profile_files", &["iccid", "parent", "fid"], &["iccid", "parent", "fid"], true)],
    defaults |_| {},
    check |row| (0..=65535).contains(&row["size"].number()?)
);

table!(PROFILE_FILE_STATUS, "profile_file_status",
    ["iccid": Bytes, "parent": Bytes, "fid": Integer, "active": Integer],
    key &["iccid", "parent", "fid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["active"], Field::Integer(0 | 1))
);

table!(PROFILE_FILE_STRUCTURE, "profile_file_structure",
    ["iccid": Bytes, "snapshot": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_FILES, "profile_files",
    ["iccid": Bytes, "parent": Bytes, "fid": Integer, "content": Bytes],
    key &["iccid", "parent", "fid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_ICONS, "profile_icons",
    ["iccid": Bytes, "kind": Integer, "icon": MaybeBytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["kind"], Field::Integer(0 | 1)) &&
        (row["icon"] == Field::Absent || (row["icon"].size()? <= 1024))
);

table!(PROFILE_INSTALL_T1, "profile_install_t1",
    ["iccid": Bytes, "ifsc": Integer, "ifsd": Integer, "nad": Integer],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (1..=254).contains(&row["ifsc"].number()?) &&
        (1..=254).contains(&row["ifsd"].number()?) &&
        (0..=255).contains(&row["nad"].number()?)
);

table!(PROFILE_LPR_CONFIGURATION, "profile_lpr_configuration",
    ["iccid": Bytes, "configuration": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_OWNER, "profile_owner",
    ["iccid": Bytes, "owner": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_RPM_CONFIGURATION, "profile_rpm_configuration",
    ["iccid": Bytes, "configuration": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILE_SERVICES, "profile_services",
    ["iccid": Bytes, "hri_address": MaybeText, "service_description": MaybeBytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| row["hri_address"] != Field::Absent || row["service_description"] != Field::Absent
);

table!(PROFILE_SIGNERS, "profile_signers",
    ["iccid": Bytes, "ci": Bytes, "v3": Integer],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["ci"], Field::Bytes(_)) && (row["ci"].size()? == 20)) &&
        matches!(row["v3"], Field::Integer(0 | 1))
);

table!(PROFILE_TERMINATED_ENTRIES, "profile_terminated_entries",
    ["iccid": Bytes, "path": Bytes],
    key &["iccid", "path"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (2..=10).contains(&row["path"].size()?) && ((row["path"].size()? % 2) == 0)
);

table!(PROFILE_VENDOR_SERVICES, "profile_vendor_services",
    ["iccid": Bytes, "services": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(PROFILES, "profiles",
    ["iccid": Bytes, "aid": Bytes, "provider": MaybeText, "name": MaybeText, "class": Integer, "package_length": Integer, "nickname": Text, "policy": Integer, "esim_port": MaybeInteger],
    key &["iccid"], None, unique &[&["esim_port"], &["aid"]],
    owners [("card_ports", &["esim_port"], &["port"], false)],
    defaults |row| { row["nickname"] = Field::Text(String::new()); row["policy"] = Field::Integer(0); },
    check |row| matches!(row["policy"], Field::Integer(0 | 32 | 64 | 96 | 160 | 192 | 224)) &&
        row["iccid"].size()? == 10 &&
        (1..=vesta_profile::MAX_PACKAGE_BYTES as i64).contains(&row["package_length"].number()?)
);

table!(RFM_CHAINS, "rfm_chains",
    ["port": Integer, "iccid": Bytes, "context": Bytes],
    key &["port"], Some("port"), unique &[&["iccid"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (0..=31).contains(&row["port"].number()?)
);

table!(ROOT_DISCOVERY, "root_discovery",
    ["position": Integer, "address": Text],
    key &["position"], Some("position"), unique &[],
    owners [],
    defaults |_| {},
    check |row| true
);

table!(RPM_PENDING, "rpm_pending",
    ["port": Integer, "disable_iccid": MaybeBytes, "delete_disabled": Integer, "enable_iccid": MaybeBytes],
    key &["port"], Some("port"), unique &[],
    owners [("profiles", &["enable_iccid"], &["iccid"], false), ("profiles", &["disable_iccid"], &["iccid"], false)],
    defaults |_| {},
    check |row| (row["disable_iccid"] != Field::Absent || row["enable_iccid"] != Field::Absent) &&
        ((row["delete_disabled"].number()? == 0) || row["disable_iccid"] != Field::Absent) &&
        (0..=31).contains(&row["port"].number()?) &&
        matches!(row["delete_disabled"], Field::Integer(0 | 1))
);

table!(RSP_CLOCK, "rsp_clock",
    ["slot": Integer, "lower_time": Integer],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| row["slot"].number()? == 1
);

table!(SCP03_DOMAIN_ALLOCATIONS, "scp03_domain_allocations",
    ["iccid": Bytes, "aid": Bytes, "bytes": Integer],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (row["bytes"].number()? > 0)
);

table!(SCP03_INCOMPLETE, "scp03_incomplete",
    ["iccid": Bytes, "aid": Bytes, "version": Integer, "slots": Integer, "keys": Bytes],
    key &["iccid", "aid", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (48..=63).contains(&row["version"].number()?) &&
        (1..=6).contains(&row["slots"].number()?) &&
        matches!(row["keys"].size()?, 48 | 72 | 96)
);

table!(SCP03_KEYSETS, "scp03_keysets",
    ["iccid": Bytes, "aid": Bytes, "version": Integer, "keys": Bytes],
    key &["iccid", "aid", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (48..=63).contains(&row["version"].number()?) &&
        matches!(row["keys"].size()?, 48 | 72 | 96)
);

table!(SCP03_MANAGED_VERSIONS, "scp03_managed_versions",
    ["iccid": Bytes, "aid": Bytes, "version": Integer],
    key &["iccid", "aid", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (48..=63).contains(&row["version"].number()?)
);

table!(SCP11_PEERS, "scp11_peers",
    ["iccid": Bytes, "aid": Bytes, "generation": Integer, "certificate": MaybeBytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |row| { row["generation"] = Field::Integer(0); },
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (matches!(row["generation"], Field::Integer(_)) && (row["generation"].number()? >= 0))
);

table!(SCP11_PENDING_CONTENT, "scp11_pending_content",
    ["position": Integer, "iccid": Bytes, "aid": Bytes],
    key &["position"], Some("position"), unique &[&["iccid", "aid"]],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (row["position"].number()? >= 0) &&
        (5..=16).contains(&row["aid"].size()?)
);

table!(SCP80_ADDED_SETS, "scp80_added_sets",
    ["iccid": Bytes, "aid": Bytes, "version": Integer, "mac_len": Integer],
    key &["iccid", "aid", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (1..=15).contains(&row["version"].number()?) &&
        matches!(row["mac_len"], Field::Integer(4 | 8))
);

table!(SCP80_COUNTERS, "scp80_counters",
    ["iccid": Bytes, "sd": Bytes, "version": Integer, "value": Integer],
    key &["iccid", "sd", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (1..=15).contains(&row["version"].number()?) &&
        (0..=1099511627775).contains(&row["value"].number()?)
);

table!(SCP80_KEYS, "scp80_keys",
    ["iccid": Bytes, "aid": Bytes, "version": Integer, "id": Integer, "key": Bytes],
    key &["iccid", "aid", "version", "id"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (1..=15).contains(&row["version"].number()?) &&
        (1..=3).contains(&row["id"].number()?) &&
        matches!(row["key"].size()?, 16 | 24 | 32)
);

table!(SCP80_MANAGED_FACTORY_SETS, "scp80_managed_factory_sets",
    ["iccid": Bytes, "aid": Bytes, "version": Integer, "prepaid": Integer],
    key &["iccid", "aid", "version"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (1..=15).contains(&row["version"].number()?) &&
        (1..=97).contains(&row["prepaid"].number()?)
);

table!(SCP80_NAA_USSD_SUBMIT, "scp80_naa_ussd_submit",
    ["iccid": Bytes, "aid": Bytes, "ref": Integer, "seq": Integer, "packet": MaybeBytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (0..=255).contains(&row["ref"].number()?) &&
        (1..=255).contains(&row["seq"].number()?) &&
        (row["packet"] == Field::Absent || (row["packet"] == Field::Absent || (160..=39780).contains(&row["packet"].size()?)))
);

table!(SCP80_SHORT_USSD_SUBMIT, "scp80_short_ussd_submit",
    ["iccid": Bytes, "aid": Bytes, "packet": Bytes],
    key &["iccid", "aid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (5..=16).contains(&row["aid"].size()?) &&
        (1..=159).contains(&row["packet"].size()?)
);

table!(SCP80_SMS_REFS, "scp80_sms_refs",
    ["iccid": Bytes, "ref": Integer],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (0..=65535).contains(&row["ref"].number()?)
);

table!(SCP80_SMS_SUBMIT, "scp80_sms_submit",
    ["iccid": Bytes, "command": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (1..=255).contains(&row["command"].size()?)
);

table!(SCP80_SMS_SUBMIT_PARTS, "scp80_sms_submit_parts",
    ["iccid": Bytes, "seq": Integer, "command": Bytes],
    key &["iccid", "seq"], None, unique &[],
    owners [("scp80_sms_submit", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (2..=255).contains(&row["seq"].number()?) &&
        (1..=255).contains(&row["command"].size()?)
);

table!(SCP80_USSD_PARTS, "scp80_ussd_parts",
    ["iccid": Bytes, "aid": Bytes, "ref": Integer, "total": Integer, "seq": Integer, "data": Bytes, "received": Integer],
    key &["iccid", "aid", "ref", "seq"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (0..=255).contains(&row["ref"].number()?) &&
        (1..=255).contains(&row["total"].number()?) &&
        (1..=row["total"].number()?).contains(&row["seq"].number()?) &&
        (1..=156).contains(&row["data"].size()?)
);

table!(SCP81_SESSIONS, "scp81_sessions",
    ["port": Integer, "position": Integer, "iccid": Bytes, "domain": Bytes, "tar": Bytes, "attempts": Integer, "addresses": Bytes, "client": Bytes, "parked": Integer],
    key &["port", "position"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (0..=8).contains(&row["position"].number()?) &&
        (5..=16).contains(&row["domain"].size()?) &&
        (row["tar"].size()? == 3) &&
        (1..=65535).contains(&row["attempts"].number()?) &&
        matches!(row["parked"], Field::Integer(0 | 1))
);

table!(SIM_AKA_BINDING, "sim_aka_binding",
    ["iccid": Bytes, "aid": Bytes],
    key &["iccid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| (matches!(row["aid"], Field::Bytes(_)) && (7..=16).contains(&row["aid"].size()?))
);

table!(SUBSCRIPTIONS, "subscriptions",
    ["iccid": Bytes, "event": Integer, "address": Text],
    key &["rowid"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| true
);

table!(UICC_SUSPENSION, "uicc_suspension",
    ["slot": Integer, "token": Bytes, "issued_ms": Integer, "expires_ms": Integer, "context": Bytes],
    key &["slot"], Some("slot"), unique &[],
    owners [],
    defaults |_| {},
    check |row| (row["slot"].number()? == 1) &&
        (row["token"].size()? == 8) &&
        (row["expires_ms"].number()? >= row["issued_ms"].number()?)
);

table!(USIM_GROUP_CMAC, "usim_group_cmac",
    ["iccid": Bytes, "aid": Bytes, "list_fid": Integer, "group_id": Bytes, "slot": Integer, "key": Bytes],
    key &["iccid", "aid", "list_fid", "group_id", "slot"], None, unique &[],
    owners [("profiles", &["iccid"], &["iccid"], true)],
    defaults |_| {},
    check |row| matches!(row["list_fid"], Field::Integer(28593 | 28595)) &&
        (row["group_id"].size()? == 4) &&
        matches!(row["slot"], Field::Integer(1 | 2)) &&
        (row["key"].size()? == 16)
);

pub(super) const TABLES: &[&Definition] = &[
    &AKA_SEQUENCE,
    &AKA_USES,
    &APPLET_FIELDS,
    &APPLICATION_HISTORY,
    &ARA_ABSENT_MASTERS,
    &ARA_CLIENT_KEYS,
    &ARA_CLIENT_REGISTRY,
    &ARA_CLIENTS,
    &ARA_KEYS,
    &ARA_POLICY,
    &CARD,
    &CARD_ARA_POLICY,
    &CARD_PORTS,
    &CAT_CB_PARTS,
    &CAT_CDMA_SMS,
    &CAT_CELL_BROADCAST,
    &CAT_FILE_UPDATES,
    &CAT_MMS_NOTIFICATIONS,
    &CAT_MMS_TRANSFERS,
    &CAT_PROSE_ATTEMPTS,
    &CAT_PROSE_REPORTS,
    &CAT_SMS_ASSEMBLED,
    &CAT_SMS_PARTS,
    &CAT_SMS_PP,
    &CONFIGURED_DP,
    &CSIM_A_KEY,
    &CSIM_AKA_BINDING,
    &CSIM_BAK,
    &CSIM_EHRPD,
    &CSIM_OTASP_PASSWORD,
    &CSIM_PACKET_DATA,
    &CSIM_ROOT_KEY,
    &CSIM_SERVICE_KEY,
    &CSIM_SSD,
    &CSIM_UAK,
    &CSIM_WLAN,
    &DOMAIN_KEY_ALLOCATIONS,
    &DOMAIN_RECEIPT_COUNTERS,
    &EAP_SIM_STATE,
    &EUM_INFO,
    &FACTORY_CERTIFICATION,
    &FACTORY_DP,
    &FACTORY_ENV_CLASSES,
    &FACTORY_PP,
    &FACTORY_RAT,
    &FACTORY_SAS,
    &FACTORY_TEST_PROFILES,
    &FACTORY_TRE,
    &FACTORY_UMPC,
    &GBA_APPLET_KEY,
    &GBA_BOOTSTRAP,
    &GBA_LOCAL_KEY,
    &GBA_LOCAL_POLICY,
    &GBA_LOCAL_RULE,
    &GBA_MASTER_SA,
    &GBA_NAF,
    &GBA_RETIRED_ENDPOINT_KEY,
    &GP_RECORDS,
    &MBMS_SERVICE,
    &MBMS_USER,
    &NOTIFICATIONS,
    &PACKAGE_STATIC_FIELDS,
    &PENDING_MEMORY_RESET,
    &PIN_STATE,
    &PROFILE_BF76,
    &PROFILE_BER_LIMITS,
    &PROFILE_DEVICE_CHANGE_CONFIGURATION,
    &PROFILE_DP_DATA,
    &PROFILE_EMPTY_NOTIFICATION_CONFIG,
    &PROFILE_ENTERPRISE_CONFIGURATION,
    &PROFILE_FILE_SIZES,
    &PROFILE_FILE_STATUS,
    &PROFILE_FILE_STRUCTURE,
    &PROFILE_FILES,
    &PROFILE_ICONS,
    &PROFILE_INSTALL_T1,
    &PROFILE_LPR_CONFIGURATION,
    &PROFILE_OWNER,
    &PROFILE_RPM_CONFIGURATION,
    &PROFILE_SERVICES,
    &PROFILE_SIGNERS,
    &PROFILE_TERMINATED_ENTRIES,
    &PROFILE_VENDOR_SERVICES,
    &PROFILES,
    &RFM_CHAINS,
    &ROOT_DISCOVERY,
    &RPM_PENDING,
    &RSP_CLOCK,
    &SCP03_DOMAIN_ALLOCATIONS,
    &SCP03_INCOMPLETE,
    &SCP03_KEYSETS,
    &SCP03_MANAGED_VERSIONS,
    &SCP11_PEERS,
    &SCP11_PENDING_CONTENT,
    &SCP80_ADDED_SETS,
    &SCP80_COUNTERS,
    &SCP80_KEYS,
    &SCP80_MANAGED_FACTORY_SETS,
    &SCP80_NAA_USSD_SUBMIT,
    &SCP80_SHORT_USSD_SUBMIT,
    &SCP80_SMS_REFS,
    &SCP80_SMS_SUBMIT,
    &SCP80_SMS_SUBMIT_PARTS,
    &SCP80_USSD_PARTS,
    &SCP81_SESSIONS,
    &SIM_AKA_BINDING,
    &SUBSCRIPTIONS,
    &UICC_SUSPENSION,
    &USIM_GROUP_CMAC,
];
