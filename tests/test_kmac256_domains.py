from hardening.kmac256_domains import (
    OP_AUTH, PROFILES, RATCHET, SESSION, authenticate_operation,
    bind_session, derive_ratchet, kmac256,
)

def test_nist_sp800_185_kmac256_sample_1():
    key=bytes(range(0x40,0x60))
    message=bytes.fromhex("00010203")
    expected=("20c570c31346f703c9ac36c61c03cb64"
              "c3970d0cfc787e9b79599d273a68d2f7"
              "f69d4cc3de9d104a351689f27cf6f595"
              "1f0103f33f4f24871024d9c27773a8dd")
    assert kmac256(key,message,b"My Tagged Application",64).hex()==expected

def test_each_use_site_has_unique_fixed_customization():
    assert len({p.customization for p in PROFILES})==3
    assert len({p.output_length for p in PROFILES})==1
    assert (RATCHET,OP_AUTH,SESSION)==PROFILES

def test_cross_domain_outputs_are_not_interchangeable():
    key=b"k"*32
    frame=b"same otherwise-valid frame"
    outputs={
        derive_ratchet(key,frame),
        authenticate_operation(key,frame),
        bind_session(key,frame),
    }
    assert len(outputs)==3

def test_wrong_domain_mac_does_not_equal_expected_operation_mac():
    key=b"k"*32
    frame=b"operation=delete;resource=record-7"
    expected=authenticate_operation(key,frame)
    wrong=kmac256(key,b"OPAUTH\x00"+frame,RATCHET.customization,64)
    assert wrong != expected

def test_rejects_short_key_and_invalid_length():
    import pytest
    with pytest.raises(ValueError): kmac256(b"short",b"m",b"c")
    with pytest.raises(ValueError): kmac256(b"k"*32,b"m",b"c",0)

def test_no_profile_customization_is_reused():
    assert RATCHET.customization != OP_AUTH.customization
    assert OP_AUTH.customization != SESSION.customization
    assert SESSION.customization != RATCHET.customization
