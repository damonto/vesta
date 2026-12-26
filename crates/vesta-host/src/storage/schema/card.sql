-- The directory and the per-port state are committed in the same transaction.
CREATE TABLE card(
    eid BLOB NOT NULL CHECK(length(eid)=16),
    seq INTEGER NOT NULL DEFAULT 0,
    cold_atr_history BLOB NOT NULL DEFAULT x'' CHECK(length(cold_atr_history)<=15),
    mep_mode INTEGER CHECK(mep_mode IN (1,2,3))
);
CREATE TABLE card_ports(
    port INTEGER PRIMARY KEY CHECK(port BETWEEN 0 AND 31),
    prior_operational BLOB, pending_iccid BLOB,
    pending_enable INTEGER CHECK(pending_enable IN (0,1)),
    terminated INTEGER NOT NULL DEFAULT 0 CHECK(terminated IN (0,1)),
    CHECK((pending_enable IS NULL)=(pending_iccid IS NULL))
);
CREATE TABLE profiles(
    iccid BLOB PRIMARY KEY, aid BLOB UNIQUE NOT NULL,
    provider TEXT NOT NULL, name TEXT NOT NULL, class INTEGER NOT NULL, upp BLOB NOT NULL,
    nickname TEXT NOT NULL DEFAULT '',
    policy INTEGER NOT NULL DEFAULT 0 CHECK(policy IN (0,32,64,96,160,192,224)),
    esim_port INTEGER UNIQUE REFERENCES card_ports(port)
);
CREATE TABLE subscriptions(
    iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
    event INTEGER NOT NULL, address TEXT NOT NULL
);
CREATE TABLE notifications(seq INTEGER PRIMARY KEY, event INTEGER NOT NULL, metadata BLOB NOT NULL, result BLOB NOT NULL);

CREATE TABLE scp03_keysets(
            iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
            aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
            version INTEGER NOT NULL CHECK(version BETWEEN 48 AND 63),
            keys BLOB NOT NULL CHECK(length(keys) IN (48,72,96)),
            PRIMARY KEY(iccid,aid,version));
CREATE TABLE scp03_incomplete(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        version INTEGER NOT NULL CHECK(version BETWEEN 48 AND 63),
        slots INTEGER NOT NULL CHECK(slots BETWEEN 1 AND 6),
        keys BLOB NOT NULL CHECK(length(keys) IN (48,72,96)),
        PRIMARY KEY(iccid,aid,version));
CREATE TABLE scp03_managed_versions(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        version INTEGER NOT NULL CHECK(version BETWEEN 48 AND 63),
        PRIMARY KEY(iccid,aid,version)) WITHOUT ROWID;
CREATE TABLE scp03_domain_allocations(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        bytes INTEGER NOT NULL CHECK(bytes>0), PRIMARY KEY(iccid,aid)) WITHOUT ROWID;

CREATE TABLE factory_rat(slot INTEGER PRIMARY KEY CHECK(slot=1), der BLOB NOT NULL);
    INSERT INTO factory_rat VALUES(1,x'BF4302A000');

CREATE TABLE configured_dp(slot INTEGER PRIMARY KEY CHECK(slot=1),
        address TEXT NOT NULL, allowed_ci BLOB CHECK(length(allowed_ci)=20));
CREATE TABLE factory_dp(slot INTEGER PRIMARY KEY CHECK(slot=1),
        address TEXT NOT NULL CHECK(length(address)>0), allowed_ci BLOB CHECK(length(allowed_ci)=20));

CREATE TABLE gp_records(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        position INTEGER NOT NULL CHECK(position>=0), fields BLOB NOT NULL CHECK(length(fields)>0),
        PRIMARY KEY(iccid,position)) WITHOUT ROWID;

CREATE TABLE scp11_pending_content(
        position INTEGER PRIMARY KEY CHECK(position>=0),
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        UNIQUE(iccid,aid));

CREATE TABLE profile_file_structure(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        snapshot BLOB NOT NULL) WITHOUT ROWID;

CREATE TABLE factory_test_profiles(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE) WITHOUT ROWID;

CREATE TABLE profile_ber_limits(
        iccid BLOB NOT NULL,parent BLOB NOT NULL,fid INTEGER NOT NULL,
        reserved INTEGER NOT NULL CHECK(reserved BETWEEN 0 AND 65535),
        maximum INTEGER CHECK(maximum BETWEEN 0 AND 65535),
        PRIMARY KEY(iccid,parent,fid), FOREIGN KEY(iccid,parent,fid)
        REFERENCES profile_files(iccid,parent,fid) ON DELETE CASCADE) WITHOUT ROWID;

CREATE TABLE profile_terminated_entries(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        path BLOB NOT NULL CHECK(length(path) BETWEEN 2 AND 10 AND length(path)%2=0),
        PRIMARY KEY(iccid,path)) WITHOUT ROWID;

CREATE TABLE scp11_peers(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        generation INTEGER NOT NULL DEFAULT 0 CHECK(typeof(generation)='integer' AND generation>=0),
        certificate BLOB,
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;

CREATE TABLE domain_receipt_counters(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        value INTEGER NOT NULL CHECK(value BETWEEN 1 AND 65535),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
CREATE TABLE domain_key_allocations(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        bytes INTEGER NOT NULL CHECK(bytes BETWEEN 1 AND 4294967295),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
CREATE TABLE profile_empty_notification_config(iccid BLOB PRIMARY KEY
        REFERENCES profiles(iccid) ON DELETE CASCADE) WITHOUT ROWID;
CREATE TABLE pin_state(
    iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
    state BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE applet_fields(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, fields BLOB NOT NULL, PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
CREATE TABLE package_static_fields(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, fields BLOB NOT NULL, PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
CREATE TABLE profile_files(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        parent BLOB NOT NULL, fid INTEGER NOT NULL, content BLOB NOT NULL,
        PRIMARY KEY(iccid,parent,fid)) WITHOUT ROWID;
CREATE TABLE profile_file_status(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        parent BLOB NOT NULL,fid INTEGER NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)),
        PRIMARY KEY(iccid,parent,fid)) WITHOUT ROWID;
CREATE TABLE profile_file_sizes(
        iccid BLOB NOT NULL,parent BLOB NOT NULL,fid INTEGER NOT NULL,
        size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 65535),
        PRIMARY KEY(iccid,parent,fid), FOREIGN KEY(iccid,parent,fid)
        REFERENCES profile_files(iccid,parent,fid) ON DELETE CASCADE) WITHOUT ROWID;
CREATE TABLE application_history(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, position INTEGER NOT NULL, PRIMARY KEY(iccid,aid),
        UNIQUE(iccid,position)) WITHOUT ROWID;

CREATE TABLE eum_info(
    slot INTEGER PRIMARY KEY CHECK(slot=1), additional_info BLOB NOT NULL
    CHECK(typeof(additional_info)='blob' AND length(additional_info)<=32));
CREATE TABLE factory_sas(slot INTEGER PRIMARY KEY CHECK(slot=1),
    number TEXT NOT NULL);

CREATE TABLE factory_pp(slot INTEGER PRIMARY KEY CHECK(slot=1),
    version BLOB NOT NULL CHECK(typeof(version)='blob' AND length(version)=3));

CREATE TABLE factory_umpc(
    slot INTEGER PRIMARY KEY CHECK(slot=1), value BLOB NOT NULL CHECK(typeof(value)='blob' AND length(value)=5));

CREATE TABLE factory_env_classes(
    slot INTEGER PRIMARY KEY CHECK(slot=1), value BLOB NOT NULL CHECK(typeof(value)='blob' AND length(value) BETWEEN 1 AND 65535));

CREATE TABLE factory_certification(
    slot INTEGER PRIMARY KEY CHECK(slot=1), platform_label TEXT NOT NULL,
    discovery_url TEXT NOT NULL);

CREATE TABLE factory_tre(
    slot INTEGER PRIMARY KEY CHECK(slot=1), product_reference TEXT,
    remote_memory INTEGER NOT NULL CHECK(remote_memory IN (0,1)),
    CHECK(product_reference IS NOT NULL OR remote_memory=0));

CREATE TABLE cat_file_updates(
        port INTEGER NOT NULL, channel INTEGER NOT NULL CHECK(channel BETWEEN 0 AND 19),
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, path BLOB NOT NULL, tag BLOB NOT NULL,
        PRIMARY KEY(port, channel)) WITHOUT ROWID;

CREATE TABLE cat_cell_broadcast(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, page BLOB NOT NULL CHECK(length(page)=88),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;

CREATE TABLE cat_cdma_sms(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        envelope INTEGER NOT NULL CHECK(envelope IN (209,210)),
        tpdu BLOB NOT NULL CHECK(length(tpdu) BETWEEN 1 AND 65535),
        PRIMARY KEY(iccid,aid,envelope)) WITHOUT ROWID;

CREATE TABLE profile_install_t1(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        ifsc INTEGER NOT NULL CHECK(ifsc BETWEEN 1 AND 254),
        ifsd INTEGER NOT NULL CHECK(ifsd BETWEEN 1 AND 254),
        nad INTEGER NOT NULL CHECK(nad BETWEEN 0 AND 255));

CREATE TABLE profile_icons(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        kind INTEGER NOT NULL CHECK(kind IN (0,1)), icon BLOB CHECK(length(icon)<=1024));

CREATE TABLE profile_services(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        hri_address TEXT, service_description BLOB,
        CHECK(hri_address IS NOT NULL OR service_description IS NOT NULL));

CREATE TABLE profile_android_carrier_rules(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        records BLOB NOT NULL CHECK(typeof(records)='blob' AND length(records)<=65535));

CREATE TABLE profile_vendor_services(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        services BLOB NOT NULL);

CREATE TABLE profile_signers(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        ci BLOB NOT NULL CHECK(typeof(ci)='blob' AND length(ci)=20),
        v3 INTEGER NOT NULL CHECK(v3 IN (0,1))) WITHOUT ROWID;
CREATE TABLE profile_rpm_configuration(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        configuration BLOB NOT NULL);
CREATE TABLE profile_device_change_configuration(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        configuration BLOB NOT NULL);
CREATE TABLE profile_lpr_configuration(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        configuration BLOB NOT NULL);
CREATE TABLE profile_dp_data(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        data BLOB NOT NULL CHECK(length(data) BETWEEN 5 AND 128));

CREATE TABLE profile_owner(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE, owner BLOB NOT NULL);
CREATE TABLE root_discovery(
        position INTEGER PRIMARY KEY, address TEXT NOT NULL);

CREATE TABLE eap_sim_state(
    iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
    aid BLOB NOT NULL, df INTEGER NOT NULL, key_reference INTEGER NOT NULL,
    permanent BLOB NOT NULL, pseudonym BLOB, reauth_identity BLOB,
    master_key BLOB CHECK(length(master_key)=20), counter INTEGER CHECK(counter BETWEEN 0 AND 65535),
    CHECK((reauth_identity IS NULL)=(master_key IS NULL) AND (master_key IS NULL)=(counter IS NULL)),
    PRIMARY KEY(iccid,aid,df,key_reference)
) WITHOUT ROWID;
