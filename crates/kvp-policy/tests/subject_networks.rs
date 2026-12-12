use kvp_policy::{subject_hash, VerifiedPolicy};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

const SID: &str = "local:0123456789abcdef0123456789abcdef";

fn fixture() -> Value {
    json!({"version":2,"lab_only":false,"organization_id":"org-a","revision":1,
        "issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
        "bindings":[{"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
        "subject_bindings":[{"organization_id":"org-a","subject_sid":SID,"hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l3"]}],
        "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},
                 {"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],
        "revoked_subjects":[],
        "router":{"interfaces":[
          {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":30,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
          {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],
          "subject_networks":[{"hub_id":"hub-a","port_id":1,"subject_sid":SID,
             "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],
             "dns":[{"suffix":"fixture.example","servers":["10.2.0.53"]}]}]}})
}

fn verify(doc: &Value) -> Result<VerifiedPolicy, kvp_policy::Error> {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let bytes = serde_json::to_vec(doc).unwrap();
    VerifiedPolicy::verify_active_candidate_readonly(&bytes, signer.sign(&bytes).as_ref(), signer.public_key().as_ref(), "org-a", 20, |_| Ok(()))
}

#[test]
fn explicit_signed_subject_rights_and_legacy_default() {
    let doc = fixture();
    let verified = verify(&doc).unwrap();
    assert_eq!(verified.authorize_subject_network("org-a", "hub-a", 1, SID, 20).unwrap().routes[0].prefix, "10.2.0.0/24");
    assert_eq!(verified.authorize_subject_network("org-a", "hub-a", 1, SID, 20).unwrap().dns[0].suffix, "fixture.example");
    for (org, hub, port, sid, now) in [("other", "hub-a", 1, SID, 20), ("org-a", "hub-b", 1, SID, 20),
        ("org-a", "hub-a", 2, SID, 20), ("org-a", "hub-a", 1, "local:11111111111111111111111111111111", 20),
        ("org-a", "hub-a", 1, SID, 100)] {
        assert!(verified.authorize_subject_network(org, hub, port, sid, now).is_err());
    }
    let mut legacy = doc.clone();
    legacy["router"].as_object_mut().unwrap().remove("subject_networks");
    let verified = verify(&legacy).unwrap();
    assert!(verified.authorize_subject_network("org-a", "hub-a", 1, SID, 20).is_err());
    assert!(!serde_json::to_string(verified.policy()).unwrap().contains("subject_networks"));

    let mut ad = doc.clone();
    ad["subject_bindings"][0]["subject_sid"] = json!("S-1-5-21-1-2-3-1001");
    ad["router"]["subject_networks"][0]["subject_sid"] = json!("S-1-5-21-1-2-3-1001");
    assert!(verify(&ad).unwrap().authorize_subject_network("org-a", "hub-a", 1, "S-1-5-21-1-2-3-1001", 20).is_ok());

    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let signed = serde_json::to_vec(&doc).unwrap();
    let signature = signer.sign(&signed);
    let mut altered = doc.clone();
    altered["router"]["subject_networks"][0]["routes"][0]["prefix"] = json!("10.2.0.0/25");
    assert!(VerifiedPolicy::verify_active_candidate_readonly(&serde_json::to_vec(&altered).unwrap(), signature.as_ref(), signer.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
}

#[test]
fn malformed_or_unscoped_rights_are_refused() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    for bad in ["0.0.0.0/0", "8.8.8.0/24", "10.2.0.1/24", "10.1.0.0/30", "10.3.0.0/24"] {
        let mut d = fixture(); d["router"]["subject_networks"][0]["routes"][0]["prefix"] = json!(bad); cases.push(("prefix", d));
    }
    let mut d=fixture(); d["router"]["subject_networks"][0]["routes"][0]["next_hop"]=json!("10.1.0.2"); cases.push(("next hop",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["routes"].as_array_mut().unwrap().push(json!({"prefix":"10.2.0.0/25","next_hop":"10.1.0.1"})); cases.push(("overlap",d));
    let mut d=fixture(); d["router"]["interfaces"][0]["prefix"]=json!(24); cases.push(("not /30",d));
    let mut d=fixture(); d["router"]["interfaces"][0]["neighbors"][0]["address"]=json!("10.1.0.3"); cases.push(("neighbor",d));
    let mut d=fixture(); d["router"]["interfaces"][0]["neighbors"].as_array_mut().unwrap().push(json!({"address":"10.1.0.2","mac":[2,0,0,0,0,9]})); cases.push(("ambiguous peer",d));
    let mut d=fixture(); d["router"]["interfaces"][0]["address"]=json!("10.1.0.0"); cases.push(("network address",d));
    let mut d=fixture(); d["rules"].as_array_mut().unwrap().pop(); cases.push(("ACL",d));
    let mut d=fixture(); d["router"]["permits"].as_array_mut().unwrap().pop(); cases.push(("permit",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["hub_id"]=json!("hub-b"); cases.push(("hub",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["port_id"]=json!(2); cases.push(("port",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["subject_sid"]=json!("local:11111111111111111111111111111111"); cases.push(("subject",d));
    let mut d=fixture(); d["subject_bindings"][0]["allowed_modes"]=json!(["l2"]); cases.push(("mode",d));
    let mut d=fixture(); d["subject_bindings"][0]["signed_certificate"]=json!({"authority_sha256":"a".repeat(64),"common_name":"fixture"}); cases.push(("certificate only",d));
    let mut d=fixture(); let hash: String=subject_hash("org-a",SID).unwrap().iter().map(|b|format!("{b:02x}")).collect(); d["revoked_subjects"]=json!([hash]); cases.push(("revoked",d));
    let mut d=fixture(); let g=d["router"]["subject_networks"][0].clone(); d["router"]["subject_networks"].as_array_mut().unwrap().push(g); cases.push(("duplicate",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["dns"][0]["servers"]=json!(["10.3.0.53"]); cases.push(("dns outside routes",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["dns"][0]["suffix"]=json!("*"); cases.push(("dns wildcard",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["dns"].as_array_mut().unwrap().push(json!({"suffix":"sub.fixture.example","servers":["10.2.0.53"]})); cases.push(("dns overlaps",d));
    let mut d=fixture(); d["router"]["subject_networks"][0]["routes"]=json!([]); cases.push(("empty",d));
    let mut d=fixture(); d["router"]["subject_networks"]=json!(null); cases.push(("null grants",d));
    let mut d=fixture(); d["router"]["interfaces"][1]["network"]=json!("10.0.0.0"); d["router"]["interfaces"][1]["prefix"]=json!(8); cases.push(("overlapping interfaces",d));
    for (name, doc) in cases { assert!(verify(&doc).is_err(), "accepted {name}"); }
}
