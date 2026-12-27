"""SEV-SNP collateral appraisal against real Azure packets and AMD KDS CRLs (30 Sept 2026)."""

import base64
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509

from prototype import snp_collateral as s
from tests.test_azure_execution_binding import FIXTURES as EXEC, _wcm

FIXTURES = Path(__file__).parent / "fixtures" / "snp-collateral-20260930"
NOW = datetime(2026, 9, 30, 5, 0, tzinfo=UTC)  # inside both CRL windows
SB_3016 = "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3016.html"
# AMD-SB-3016 (2026-04-14): TCB[SNP] >= 0x1B for Milan and Genoa, plus an OS
# update signalled by SEV mitigation vector bit 2.
FLOOR = s.TcbFloor(snp=0x1B, source=SB_3016, os_mitigation_bit=2)


def packets():
    milan = json.loads((FIXTURES / "live-milan-packet.json").read_text(encoding="utf-8"))
    genoa = json.loads((EXEC / "b1-approved-packet.json").read_text(encoding="utf-8"))
    return milan, genoa


def arks():
    _, _ = _wcm()  # asserts the pinned AMD root hash
    root = Path(__file__).resolve().parents[2] / "cloud-20260929" / "amd-root.pem"
    return {
        "Milan": x509.load_pem_x509_certificate(root.read_bytes()),
        "Genoa": x509.load_pem_x509_certificate((EXEC / "ark-genoa.pem").read_bytes()),
    }


def policy(**changes):
    base = s.CollateralPolicy(
        floors={"Milan": FLOOR, "Genoa": FLOOR},
        arks=arks(),
        crls={p: (FIXTURES / f"amd-{p}.crl").read_bytes() for p in ("Milan", "Genoa")},
    )
    return dataclasses.replace(base, **changes)


def denied(packet, pol=None, now=NOW):
    with pytest.raises(s.CollateralDenied) as caught:
        s.appraise_collateral(packet, pol or policy(), now=now)
    return str(caught.value)


def test_live_milan_platform_is_genuine_but_below_the_sb3016_floor():
    milan, _ = packets()
    result = s.appraise_collateral(milan, policy(), now=NOW)
    assert result["product"] == "Milan" and result["report_version"] == 3
    assert result["reported_tcb"] == {"bootloader": 4, "tee": 0, "snp": 24, "microcode": 219}
    assert result["reported_tcb"] == result["committed_tcb"] == result["launch_tcb"]
    assert result["firmware"] == "1.55.29"
    assert result["status"] == "contraindicated"
    assert result["reasons"] == ["tcb_snp_below_floor"]
    assert result["os_mitigation"] == "unproven_report_version"
    assert result["crl"]["revoked"] == 0 and result["vcek_serial_zero"]


def test_genoa_platform_from_the_earlier_run_is_also_below_the_floor():
    _, genoa = packets()
    result = s.appraise_collateral(genoa, policy(), now=NOW)
    assert result["product"] == "Genoa"
    assert result["reported_tcb"]["snp"] == 23
    assert (result["status"], result["reasons"]) == ("contraindicated", ["tcb_snp_below_floor"])
    assert result["crl"]["revoked"] == 1  # the Genoa CRL is not empty; the ASK is not on it


def test_floor_and_os_mitigation_are_each_causal():
    milan, _ = packets()
    lowered = dataclasses.replace(FLOOR, snp=24)
    pol = policy(floors={"Milan": lowered})
    result = s.appraise_collateral(milan, pol, now=NOW)
    # Firmware floor met; a version 3 report cannot prove the OS half of SB-3016.
    assert (result["status"], result["reasons"]) == ("contraindicated", ["os_mitigation_unproven"])
    accepted = dataclasses.replace(pol, accept_unproven_os_mitigation=True)
    accepted_result = s.appraise_collateral(milan, accepted, now=NOW)
    assert (accepted_result["status"], accepted_result["reasons"]) == (
        "warning", ["os_mitigation_unproven"]
    )
    assert accepted_result["os_mitigation"] == result["os_mitigation"] == "unproven_report_version"
    # The policy changes acceptance, not the evidence or the reason it is limited.
    assert {key: value for key, value in accepted_result.items() if key != "status"} == {
        key: value for key, value in result.items() if key != "status"
    }
    firmware_only = dataclasses.replace(lowered, os_mitigation_bit=None)
    result = s.appraise_collateral(milan, policy(floors={"Milan": firmware_only}), now=NOW)
    assert (result["status"], result["reasons"]) == ("affirming", [])
    raised = dataclasses.replace(firmware_only, microcode=220)
    result = s.appraise_collateral(milan, policy(floors={"Milan": raised}), now=NOW)
    assert result["reasons"] == ["tcb_microcode_below_floor"]


def test_product_line_must_be_accepted_and_pinned():
    milan, genoa = packets()
    assert denied(milan, policy(floors={"Genoa": FLOOR})) == "product_not_accepted"
    swapped = arks()
    swapped["Milan"] = swapped["Genoa"]
    assert denied(milan, policy(arks=swapped)) == "product_chain"
    assert denied(genoa, policy(arks={"Milan": arks()["Milan"]})) == "product_chain"


def test_crl_must_be_present_signed_by_the_product_ark_and_current():
    milan, _ = packets()
    assert denied(milan, policy(crls={})) == "crl_missing"
    genoa_crl = (FIXTURES / "amd-Genoa.crl").read_bytes()
    assert denied(milan, policy(crls={"Milan": genoa_crl})) == "crl_signature"
    assert denied(milan, policy(crls={"Milan": b"\x30\x00"})) == "crl_format"
    assert denied(milan, now=datetime(2026, 11, 9, 1, 0, tzinfo=UTC)) == "crl_stale"
    assert denied(milan, now=datetime(2026, 9, 22, 7, 35, tzinfo=UTC)) == "crl_stale"
    assert s.appraise_collateral(milan, policy(), now=NOW + timedelta(days=39))


def test_revoked_ask_is_denied(monkeypatch):
    """The real Genoa CRL revokes serial 131073; an ASK carrying it must fail."""
    _wcm()  # skips when the pinned WCM verifier snapshot is absent
    _, genoa = packets()
    crl = x509.load_der_x509_crl((FIXTURES / "amd-Genoa.crl").read_bytes())
    assert [c.serial_number for c in crl] == [131073]
    from wcm import _certificates

    original = _certificates.load_pem_certificate

    class Revoked:
        def __init__(self, cert):
            self._cert = cert

        def __getattr__(self, name):
            return getattr(self._cert, name)

        serial_number = 131073

    def load(data, **kwargs):
        cert = original(data, **kwargs)
        return Revoked(cert) if s._cn(cert.subject) == "SEV-Genoa" else cert

    monkeypatch.setattr(_certificates, "load_pem_certificate", load)
    assert denied(genoa) == "ask_revoked"


def _with_report(packet, offset, value):
    hcl = bytearray(base64.b64decode(packet["hcl_b64"]))
    start = 32 + offset  # HCL header precedes the report
    hcl[start : start + len(value)] = value
    return dict(packet, hcl_b64=base64.b64encode(bytes(hcl)).decode())


def test_report_must_state_the_certified_tcb_chip_and_product():
    """authenticate_ak rejects these edits by signature; this checks the collateral gate itself."""
    milan, _ = packets()
    assert denied(_with_report(milan, s._REPORTED_TCB + 6, b"\x1b")) == "vcek_tcb_mismatch"
    assert denied(_with_report(milan, s._CHIP_ID, b"\x00")) == "vcek_chip_mismatch"
    assert denied(_with_report(milan, s._CPUID + 1, b"\x11")) == "cpuid_product_mismatch"


def test_policy_rejects_malformed_floors():
    with pytest.raises(s.CollateralDenied, match="policy_floor"):
        s.TcbFloor(snp=256, source=SB_3016)
    with pytest.raises(s.CollateralDenied, match="policy_floor"):
        s.TcbFloor(snp=27)
    with pytest.raises(s.CollateralDenied, match="policy_products"):
        s.CollateralPolicy(floors={"Turin": FLOOR}, arks={}, crls={})


def test_negative_verdict_becomes_an_honest_runtime_component():
    from prototype.verifier_token import canonical_digest

    milan, _ = packets()
    result = s.appraise_collateral(milan, policy(), now=NOW)
    now = int(NOW.timestamp())
    c = s.tcb_component(
        result,
        milan,
        instance="azure-vm/30dbc542-3653-43ce-b482-885a3eedfc23",
        authority="https://verifier.example.test",
        now=now,
    )
    assert (c.component_id, c.component_type, c.status) == (
        "runtime.cpu",
        "runtime",
        "contraindicated",
    )
    assert c.reasons == ["tcb_snp_below_floor"]
    assert c.evidence_refs[0].digest == canonical_digest(milan)


def test_der_uint_rejects_negative_non_minimal_and_out_of_range_integers():
    assert s._der_uint(b"\x02\x01\x00") == 0
    assert s._der_uint(b"\x02\x01\x7f") == 127
    assert s._der_uint(b"\x02\x02\x00\x80") == 128
    assert s._der_uint(b"\x02\x02\x00\xdb") == 219
    assert s._der_uint(b"\x02\x02\x00\xff") == 255

    for bad in (
        b"\x02\x01\x80",
        b"\x02\x01\xff",
        b"\x02\x02\xff\x00",
        b"\x02\x02\x00\x00",
        b"\x02\x02\x00\x05",
        b"\x02\x02\x00\x7f",
        b"\x02\x03\x00\x00\x80",
        b"\x02\x02\x01\x00",
        b"\x02\x03\x00\x80\x00",
        None,
        "020105",
        bytearray(b"\x02\x01\x05"),
        b"\x02\x00",
        b"\x04\x01\x05",
        b"\x02\x02\x05",
    ):
        with pytest.raises(s.CollateralDenied, match="^vcek_extension_encoding$"):
            s._der_uint(bad)  # type: ignore[arg-type]


def test_tcb_floor_rejects_non_string_source_and_non_int_os_mitigation_bit():
    floor = s.TcbFloor(
        bootloader=4, tee=0, snp=27, microcode=219, source=SB_3016, os_mitigation_bit=2
    )
    assert floor.os_mitigation_bit == 2 and floor.source == SB_3016

    for bad_source in ("", None, [1], 123, {"url": SB_3016}):
        with pytest.raises(s.CollateralDenied, match="^policy_floor$"):
            s.TcbFloor(snp=27, source=bad_source)  # type: ignore[arg-type]

    for bad_bit in (True, False, 1.5, "2", -1, 64, [2]):
        with pytest.raises(s.CollateralDenied, match="^policy_floor$"):
            s.TcbFloor(snp=27, source=SB_3016, os_mitigation_bit=bad_bit)  # type: ignore[arg-type]


def test_collateral_policy_validates_floors_arks_crls_and_limits_types():
    valid = s.CollateralPolicy(floors={"Milan": FLOOR}, arks={}, crls={}, limits=["note"])
    assert valid.limits == ["note"]

    for bad_floors in (None, [], "Milan", {1: FLOOR}):
        with pytest.raises(s.CollateralDenied, match="^policy_products$"):
            s.CollateralPolicy(floors=bad_floors, arks={}, crls={})  # type: ignore[arg-type]

    for bad_floor_val in (None, {"snp": 27}, "floor", 27):
        with pytest.raises(s.CollateralDenied, match="^policy_floor$"):
            s.CollateralPolicy(
                floors={"Milan": bad_floor_val},  # type: ignore[dict-item]
                arks={},
                crls={},
            )

    for bad_arks in (None, [], {"Milan": "not-a-cert"}, {1: None}):
        with pytest.raises(s.CollateralDenied, match="^policy_arks$"):
            s.CollateralPolicy(
                floors={"Milan": FLOOR},
                arks=bad_arks,  # type: ignore[arg-type]
                crls={},
            )

    for bad_crls in (None, [], {"Milan": "not-bytes"}, {"Milan": bytearray(b"x")}, {1: b"x"}):
        with pytest.raises(s.CollateralDenied, match="^policy_crls$"):
            s.CollateralPolicy(
                floors={"Milan": FLOOR},
                arks={},
                crls=bad_crls,  # type: ignore[arg-type]
            )

    for bad_limits in (None, ("note",), "note", [1], ["ok", None]):
        with pytest.raises(s.CollateralDenied, match="^policy_limits$"):
            s.CollateralPolicy(
                floors={"Milan": FLOOR},
                arks={},
                crls={},
                limits=bad_limits,  # type: ignore[arg-type]
            )


def test_appraise_collateral_validates_packet_policy_and_timezone_aware_now(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    from types import ModuleType

    wcm_mod = ModuleType("wcm")
    certs_mod = ModuleType("wcm._certificates")
    snp_mod = ModuleType("wcm.snp")
    certs_mod.load_pem_certificate = (  # type: ignore[attr-defined]
        lambda pem, **kw: x509.load_pem_x509_certificate(pem)
    )
    snp_mod.extract_snp_report_from_hcl = (  # type: ignore[attr-defined]
        lambda hcl: hcl[32 : 32 + 1184]
    )
    monkeypatch.setitem(sys.modules, "wcm", wcm_mod)
    monkeypatch.setitem(sys.modules, "wcm._certificates", certs_mod)
    monkeypatch.setitem(sys.modules, "wcm.snp", snp_mod)

    milan, _ = packets()
    valid_policy = s.CollateralPolicy(floors={"Milan": FLOOR}, arks={}, crls={})

    for bad_policy in (None, {}, "policy"):
        with pytest.raises(s.CollateralDenied, match="^policy_inputs$"):
            s.appraise_collateral(milan, bad_policy, now=NOW)  # type: ignore[arg-type]

    for bad_now in (None, 1790683200, "2026-09-30T05:00:00Z", datetime(2026, 9, 30, 5, 0)):
        with pytest.raises(s.CollateralDenied, match="^clock_or_age$"):
            s.appraise_collateral(milan, valid_policy, now=bad_now)  # type: ignore[arg-type]

    for bad_packet in (
        None,
        [],
        "packet",
        {},
        {**milan, "hcl_b64": b"bytes"},
        {**milan, "vcek_pem": b"bytes"},
        {**milan, "intermediates_pem": "not-a-list"},
        {**milan, "intermediates_pem": [b"bytes"]},
        {**milan, "intermediates_pem": [None]},
    ):
        with pytest.raises(s.CollateralDenied, match="^platform_evidence_format$"):
            s.appraise_collateral(bad_packet, valid_policy, now=NOW)  # type: ignore[arg-type]


def test_appraise_collateral_rejects_vcek_with_negative_or_non_minimal_der_tcb(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    from types import ModuleType

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    milan, _ = packets()
    hcl_raw = base64.b64decode(milan["hcl_b64"])
    report_raw = bytearray(hcl_raw[32 : 32 + 1184])
    hwid = bytes(report_raw[s._CHIP_ID : s._CHIP_ID + 64])

    wcm_mod = ModuleType("wcm")
    certs_mod = ModuleType("wcm._certificates")
    snp_mod = ModuleType("wcm.snp")
    certs_mod.load_pem_certificate = (  # type: ignore[attr-defined]
        lambda pem, **kw: x509.load_pem_x509_certificate(pem)
    )
    snp_mod.extract_snp_report_from_hcl = (  # type: ignore[attr-defined]
        lambda hcl: hcl[32 : 32 + 1184]
    )
    monkeypatch.setitem(sys.modules, "wcm", wcm_mod)
    monkeypatch.setitem(sys.modules, "wcm._certificates", certs_mod)
    monkeypatch.setitem(sys.modules, "wcm.snp", snp_mod)

    ark_key = ec.generate_private_key(ec.SECP384R1())
    ask_key = ec.generate_private_key(ec.SECP384R1())
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    ark_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Milan")])
    ask_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-Milan")])
    vcek_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-VCEK")])

    ark_cert = (
        x509.CertificateBuilder()
        .subject_name(ark_name)
        .issuer_name(ark_name)
        .public_key(ark_key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(ark_key, hashes.SHA384())
    )
    ask_cert = (
        x509.CertificateBuilder()
        .subject_name(ask_name)
        .issuer_name(ark_name)
        .public_key(ask_key.public_key())
        .serial_number(2)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(ark_key, hashes.SHA384())
    )
    crl_der = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ark_name)
        .last_update(NOW - timedelta(hours=1))
        .next_update(NOW + timedelta(days=7))
        .sign(ark_key, hashes.SHA384())
        .public_bytes(serialization.Encoding.DER)
    )
    ask_pem = ask_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pol = s.CollateralPolicy(
        floors={"Milan": FLOOR},
        arks={"Milan": ark_cert},
        crls={"Milan": crl_der},
    )

    def _pkt(snp_der: bytes, snp_report_byte: int = 24) -> dict[str, object]:
        mut_hcl = bytearray(hcl_raw)
        mut_hcl[32 + s._REPORTED_TCB + 6] = snp_report_byte
        builder = (
            x509.CertificateBuilder()
            .subject_name(vcek_name)
            .issuer_name(ask_name)
            .public_key(vcek_key.public_key())
            .serial_number(3)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
            .add_extension(
                x509.UnrecognizedExtension(
                    ObjectIdentifier(s._VCEK_OIDS["bootloader"]), b"\x02\x01\x04"
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._VCEK_OIDS["tee"]), b"\x02\x01\x00"),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._VCEK_OIDS["snp"]), snp_der),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(
                    ObjectIdentifier(s._VCEK_OIDS["microcode"]), b"\x02\x02\x00\xdb"
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._HWID_OID), hwid),
                critical=False,
            )
        )
        vcek_pem = (
            builder.sign(ask_key, hashes.SHA384())
            .public_bytes(serialization.Encoding.PEM)
            .decode("ascii")
        )
        return {
            "hcl_b64": base64.b64encode(bytes(mut_hcl)).decode("ascii"),
            "vcek_pem": vcek_pem,
            "intermediates_pem": [ask_pem],
        }

    ok = s.appraise_collateral(_pkt(b"\x02\x01\x18", 24), pol, now=NOW)
    assert ok["reported_tcb"]["snp"] == 24

    # Non-minimal leading zero for 24 (0x00 0x18) must be rejected.
    with pytest.raises(s.CollateralDenied, match="^vcek_extension_encoding$"):
        s.appraise_collateral(_pkt(b"\x02\x02\x00\x18", 24), pol, now=NOW)

    # Negative DER integer -128 (0x80) must not be accepted as +128.
    with pytest.raises(s.CollateralDenied, match="^vcek_extension_encoding$"):
        s.appraise_collateral(_pkt(b"\x02\x01\x80", 128), pol, now=NOW)


@pytest.mark.parametrize(
    ("change", "expected_reason"),
    [
        ("vcek_issuer_as_integer", "platform_evidence_format"),
        ("vcek_issuer_as_bit_string", "platform_evidence_format"),
        ("ask_subject_as_integer", "platform_evidence_format"),
        ("ask_subject_as_bit_string", "platform_evidence_format"),
        ("ask_issuer_as_integer", "platform_evidence_format"),
        ("ask_issuer_as_bit_string", "platform_evidence_format"),
        ("ark_subject_as_integer", "product_chain"),
        ("ark_subject_as_bit_string", "product_chain"),
        ("crl_issuer_as_integer", "crl_format"),
        ("crl_issuer_as_bit_string", "crl_format"),
        ("vcek_version_1", "platform_evidence_format"),
        ("vcek_version_3", "platform_evidence_format"),
        ("vcek_version_127", "platform_evidence_format"),
        ("vcek_version_128", "platform_evidence_format"),
        ("vcek_version_255", "platform_evidence_format"),
        ("ask_version_1", "platform_evidence_format"),
        ("ask_version_3", "platform_evidence_format"),
        ("ask_version_127", "platform_evidence_format"),
        ("ask_version_128", "platform_evidence_format"),
        ("ask_version_255", "platform_evidence_format"),
        ("crl_version_0", "crl_format"),
        ("crl_version_2", "crl_format"),
        ("crl_version_3", "crl_format"),
        ("crl_version_127", "crl_format"),
        ("crl_version_128", "crl_format"),
        ("crl_version_255", "crl_format"),
        ("crl_this_update_in_year_0", "crl_format"),
        ("crl_next_update_in_year_0", "crl_format"),
        ("ask_serial_negative", "platform_evidence_format"),
        # The same at the parent commit, and held here so that they stay the same.
        ("ask_subject_as_integer_under_an_unknown_product", "vcek_product"),
        ("ask_issuer_as_integer_under_a_subject_for_another_product", "product_chain"),
        ("ask_subject_with_two_common_names", "certificate_common_name"),
        ("crl_next_update_in_year_0_signed_by_another_key", "crl_signature"),
        ("crl_this_update_in_year_0_without_next_update", "crl_stale"),
        ("ask_serial_negative_signed_by_another_key", "product_chain"),
        ("ark_of_another_product_line_subject_as_integer", None),
        ("vcek_subject_as_integer_signed_again", None),
        ("ark_issuer_as_integer", None),
    ],
)
def test_appraise_collateral_denies_a_certificate_or_crl_the_library_cannot_read(
    monkeypatch: pytest.MonkeyPatch, change: str, expected_reason: str | None
) -> None:
    """A valid synthetic chain is changed, and the appraisal must answer, not raise.

    A name: the tag of its common name's value becomes INTEGER or BIT STRING. The certificate or
    CRL still loads, and the library raises only when the name is read: for the first ValueError,
    or KeyError in its releases from 42 to 49, and for the second TypeError. A version: the number
    becomes one next to the valid one, 127, 128 or 255, and for the CRL 3 as well. The library
    refuses each on load with x509.InvalidVersion, not a ValueError. 127 is the largest that one
    byte holds, the number being signed, so 128 is the first that takes two bytes. 255 is the
    last the library answers so: for 256 it raises ValueError. An update time in year 0000 loads
    and raises ValueError when asked for, and so does the lookup of a negative serial number:
    both in a CRL or a certificate the pinned ARK signed.

    The cases after the comment come out the same at the parent commit, three of them with a
    result. They are here so that the reason or the result does not move.
    """
    import sys
    import warnings
    from types import ModuleType

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    milan, _ = packets()
    report = base64.b64decode(milan["hcl_b64"])[32 : 32 + 1184]

    wcm_mod = ModuleType("wcm")
    certs_mod = ModuleType("wcm._certificates")
    snp_mod = ModuleType("wcm.snp")
    certs_mod.load_pem_certificate = (  # type: ignore[attr-defined]
        lambda pem, **kw: x509.load_pem_x509_certificate(pem)
    )
    snp_mod.extract_snp_report_from_hcl = (  # type: ignore[attr-defined]
        lambda hcl: hcl[32 : 32 + 1184]
    )
    monkeypatch.setitem(sys.modules, "wcm", wcm_mod)
    monkeypatch.setitem(sys.modules, "wcm._certificates", certs_mod)
    monkeypatch.setitem(sys.modules, "wcm.snp", snp_mod)

    ark_key = ec.generate_private_key(ec.SECP384R1())
    ask_key = ec.generate_private_key(ec.SECP384R1())
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    other_key = ec.generate_private_key(ec.SECP384R1())
    vcek_extensions = {
        s._VCEK_OIDS["bootloader"]: b"\x02\x01\x04",
        s._VCEK_OIDS["tee"]: b"\x02\x01\x00",
        s._VCEK_OIDS["snp"]: b"\x02\x01\x18",
        s._VCEK_OIDS["microcode"]: b"\x02\x02\x00\xdb",
        s._HWID_OID: report[s._CHIP_ID : s._CHIP_ID + 64],
    }

    def name(*common_names: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn) for cn in common_names])

    def certificate(
        subject: x509.Name,
        issuer: x509.Name,
        key: ec.EllipticCurvePrivateKey,
        signer: ec.EllipticCurvePrivateKey,
        extensions: dict[str, bytes] | None = None,
    ) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(2)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
        )
        for oid, value in (extensions or {}).items():
            builder = builder.add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(oid), value), critical=False
            )
        return builder.sign(signer, hashes.SHA384())

    def revocation_list(
        this_update: datetime = NOW - timedelta(hours=1),
        next_update: datetime = NOW + timedelta(days=7),
    ) -> x509.CertificateRevocationList:
        return (
            x509.CertificateRevocationListBuilder()
            .issuer_name(name("ARK-Milan"))
            .last_update(this_update)
            .next_update(next_update)
            .sign(ark_key, hashes.SHA384())
        )

    def tlv(tag: int, content: bytes) -> bytes:
        size = len(content)
        if size < 0x80:
            length = bytes([size])
        elif size < 0x100:
            length = bytes([0x81, size])
        else:
            length = bytes([0x82, size >> 8, size & 0xFF])
        return bytes([tag]) + length + content

    def signed_again(
        der: bytes, signed: bytes, old: bytes, new: bytes, signer: ec.EllipticCurvePrivateKey
    ) -> bytes:
        """The certificate or CRL with `old` replaced by `new` in its signed part, signed again."""
        assert signed.count(old) == 1
        header = 2 if signed[1] < 0x80 else 2 + (signed[1] & 0x7F)
        changed = tlv(0x30, signed[header:].replace(old, new))
        rest = der[der.index(signed) + len(signed) :]
        algorithm = rest[: 2 + rest[1]]
        signature = signer.sign(changed, ec.ECDSA(hashes.SHA384()))
        return tlv(0x30, changed + algorithm + tlv(0x03, b"\x00" + signature))

    def with_byte(der: bytes, index: int, value: int) -> bytes:
        return der[:index] + bytes([value]) + der[index + 1 :]

    def with_name_tag(der: bytes, common_name: str, tag: int, last: bool = False) -> bytes:
        """The tag of one common name's value changed. The value is a UTF8String, tag 0x0c."""
        value = b"\x0c" + bytes([len(common_name)]) + common_name.encode()
        assert der.count(value) == (2 if last else 1)
        return with_byte(der, der.rindex(value), tag)

    def with_version(
        der: bytes, signed: bytes, number: int, signer: ec.EllipticCurvePrivateKey
    ) -> bytes:
        """The version is the signed part's first field, inside a [0] wrapper in a certificate.

        A number up to 127 is one byte, changed in place. 128 to 255 take two, so the signed part
        is written and signed again.
        """
        start = der.index(signed) + (2 if signed[1] < 0x80 else 2 + (signed[1] & 0x7F))
        wrapped = der[start] == 0xA0
        if number < 128:
            return with_byte(der, start + (4 if wrapped else 2), number)
        old = der[start : start + (5 if wrapped else 3)]
        new = (b"\xa0\x04" if wrapped else b"") + bytes([0x02, 0x02, 0x00, number])
        return signed_again(der, signed, old, new, signer)

    encoding = serialization.Encoding.DER
    ark = certificate(name("ARK-Milan"), name("ARK-Milan"), ark_key, ark_key)
    ask = certificate(name("SEV-Milan"), name("ARK-Milan"), ask_key, ark_key)
    vcek = certificate(name("SEV-VCEK"), name("SEV-Milan"), vcek_key, ask_key, vcek_extensions)
    crl = revocation_list()
    built = {"ark": ark, "ask": ask, "vcek": vcek}
    parts = {part: made.public_bytes(encoding) for part, made in built.items()}
    parts["crl"] = crl.public_bytes(encoding)
    other_arks: dict[str, x509.Certificate] = {}

    def appraise() -> dict[str, object]:
        def pem(certificate_der: bytes) -> str:
            body = base64.encodebytes(certificate_der).decode("ascii")
            return f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n"

        pol = s.CollateralPolicy(
            floors={"Milan": FLOOR},
            arks={"Milan": x509.load_der_x509_certificate(parts["ark"]), **other_arks},
            crls={"Milan": parts["crl"]},
        )
        pkt = {
            "hcl_b64": milan["hcl_b64"],
            "vcek_pem": pem(parts["vcek"]),
            "intermediates_pem": [pem(parts["ask"])],
        }
        with warnings.catch_warnings():
            # The library warns when it loads a certificate whose serial number is not positive.
            warnings.simplefilter("ignore")
            return s.appraise_collateral(pkt, pol, now=NOW)

    assert appraise()["product"] == "Milan"

    tags = {"as_integer": 0x02, "as_bit_string": 0x03}
    in_2050 = datetime(2050, 1, 1, tzinfo=UTC)
    # From 2050 on the library writes a time as GeneralizedTime, tag 0x18, year in four digits.
    year_2050, year_0 = b"\x18\x0f2050", b"\x18\x0f0000"
    if change == "ask_subject_as_integer_under_an_unknown_product":
        turin = certificate(name("SEV-VCEK"), name("SEV-Turin"), vcek_key, ask_key, vcek_extensions)
        parts["vcek"] = turin.public_bytes(encoding)
        parts["ask"] = with_name_tag(parts["ask"], "SEV-Milan", 0x02)
    elif change == "ask_issuer_as_integer_under_a_subject_for_another_product":
        genoa = certificate(name("SEV-Genoa"), name("ARK-Milan"), ask_key, ark_key)
        parts["ask"] = with_name_tag(genoa.public_bytes(encoding), "ARK-Milan", 0x02)
    elif change == "ask_subject_with_two_common_names":
        two = certificate(name("SEV-Milan", "second"), name("ARK-Milan"), ask_key, ark_key)
        parts["ask"] = two.public_bytes(encoding)
    elif change == "ark_of_another_product_line_subject_as_integer":
        genoa_ark = certificate(name("ARK-Genoa"), name("ARK-Genoa"), ark_key, ark_key)
        unreadable = with_name_tag(genoa_ark.public_bytes(encoding), "ARK-Genoa", 0x02, last=True)
        other_arks["Genoa"] = x509.load_der_x509_certificate(unreadable)
    elif change == "vcek_subject_as_integer_signed_again":
        # The function does not read the VCEK's subject, so one it could not read changes nothing.
        readable, unreadable = b"\x0c\x08SEV-VCEK", b"\x02\x08SEV-VCEK"
        parts["vcek"] = signed_again(
            parts["vcek"], vcek.tbs_certificate_bytes, readable, unreadable, ask_key
        )
    elif change == "crl_this_update_in_year_0":
        made = revocation_list(this_update=in_2050, next_update=in_2050.replace(2051))
        parts["crl"] = signed_again(
            made.public_bytes(encoding), made.tbs_certlist_bytes, year_2050, year_0, ark_key
        )
    elif change.startswith("crl_next_update_in_year_0"):
        made = revocation_list(next_update=in_2050)
        signer = other_key if change.endswith("_signed_by_another_key") else ark_key
        parts["crl"] = signed_again(
            made.public_bytes(encoding), made.tbs_certlist_bytes, year_2050, year_0, signer
        )
    elif change == "crl_this_update_in_year_0_without_next_update":
        # With no nextUpdate the CRL is stale before thisUpdate is asked for.
        made = revocation_list(this_update=in_2050, next_update=in_2050.replace(2051))
        both = year_2050 + b"0101000000Z" + b"\x18\x0f20510101000000Z"
        parts["crl"] = signed_again(
            made.public_bytes(encoding),
            made.tbs_certlist_bytes,
            both,
            year_0 + b"0101000000Z",
            ark_key,
        )
    elif change.startswith("ask_serial_negative"):
        # [0] { INTEGER 2 } is the version and the INTEGER after it the serial number: 2 becomes -2.
        positive, negative = bytes.fromhex("a003020102020102"), bytes.fromhex("a0030201020201fe")
        signer = other_key if change.endswith("_signed_by_another_key") else ark_key
        parts["ask"] = signed_again(
            parts["ask"], ask.tbs_certificate_bytes, positive, negative, signer
        )
    elif change == "ark_issuer_as_integer":
        # The function does not read the pinned ARK's issuer. Its validity follows it, which
        # tells it from the subject, the same name; the ARK is signed again by its own key.
        readable, unreadable = b"\x0c\x09ARK-Milan\x30\x1e", b"\x02\x09ARK-Milan\x30\x1e"
        parts["ark"] = signed_again(
            parts["ark"], ark.tbs_certificate_bytes, readable, unreadable, ark_key
        )
    else:
        part, field, how = change.split("_", 2)
        if field == "version":
            signed = crl.tbs_certlist_bytes if part == "crl" else built[part].tbs_certificate_bytes
            signer = ask_key if part == "vcek" else ark_key
            parts[part] = with_version(parts[part], signed, int(how), signer)
        else:
            # The issuer comes before the subject; the self-signed ARK carries one name twice.
            names_the_ask = (part, field) in {("vcek", "issuer"), ("ask", "subject")}
            holder = "SEV-Milan" if names_the_ask else "ARK-Milan"
            parts[part] = with_name_tag(parts[part], holder, tags[how], last=part == "ark")

    if expected_reason is None:
        assert appraise()["product"] == "Milan"
    else:
        with pytest.raises(s.CollateralDenied, match=f"^{expected_reason}$"):
            appraise()


@pytest.mark.parametrize("which", ["issuer", "subject"])
def test_name_denies_a_read_that_raises_key_error(which: str) -> None:
    """_name must deny, not raise, when the library answers a name with KeyError.

    The library's releases from 42 to 49 raise KeyError when they read a name whose value is
    tagged INTEGER, as for most other tags, where 50.0.0 to 51.0.0 raise ValueError. The holder
    stands in for one of the former, so that the handler is held whichever release is installed.
    In those releases the key is the value's tag, 2 in the cases that feed a real INTEGER. The
    holder is given each key from 0 to 255 in turn, which is more than the library raises, and
    one that is not a number, so that no handler passes by catching KeyError for some keys only.
    """

    class Holder:
        def __init__(self, key: object) -> None:
            self._key = key

        def __getattr__(self, asked: str) -> object:
            if asked == which:
                raise KeyError(self._key)
            raise AttributeError(asked)

    for error_key in (*range(256), "not a tag"):
        with pytest.raises(s.CollateralDenied, match="^the_reason_given$"):
            s._name(Holder(error_key), which, "the_reason_given")


def test_tcb_component_validates_appraisal_packet_and_identifiers():
    milan, _ = packets()
    valid_appraisal = {
        "profile": s.PROFILE,
        "status": "contraindicated",
        "reasons": ["tcb_snp_below_floor"],
    }
    now = int(NOW.timestamp())
    comp = s.tcb_component(
        valid_appraisal,
        milan,
        instance="azure-vm/test",
        authority="https://verifier.example.test",
        now=now,
    )
    assert comp.status == "contraindicated"

    for bad_appraisal in (
        None,
        [],
        {},
        {"status": "affirming", "reasons": []},
        {"profile": s.PROFILE, "status": 123, "reasons": []},
        {"profile": s.PROFILE, "status": "affirming", "reasons": "not-a-list"},
        {"profile": s.PROFILE, "status": "affirming", "reasons": [123]},
        {"profile": s.PROFILE, "status": "not-a-valid-status", "reasons": []},
    ):
        with pytest.raises(s.CollateralDenied, match="^component_inputs$"):
            s.tcb_component(
                bad_appraisal,  # type: ignore[arg-type]
                milan,
                instance="azure-vm/test",
                authority="https://verifier.example.test",
                now=now,
            )

    for bad_packet in (None, [], "packet"):
        with pytest.raises(s.CollateralDenied, match="^component_inputs$"):
            s.tcb_component(
                valid_appraisal,
                bad_packet,  # type: ignore[arg-type]
                instance="azure-vm/test",
                authority="https://verifier.example.test",
                now=now,
            )

    for bad_id in ("", None, 123):
        with pytest.raises(s.CollateralDenied, match="^component_inputs$"):
            s.tcb_component(
                valid_appraisal,
                milan,
                instance=bad_id,  # type: ignore[arg-type]
                authority="https://verifier.example.test",
                now=now,
            )
        with pytest.raises(s.CollateralDenied, match="^component_inputs$"):
            s.tcb_component(
                valid_appraisal,
                milan,
                instance="azure-vm/test",
                authority=bad_id,  # type: ignore[arg-type]
                now=now,
            )


@pytest.mark.parametrize(
    ("case", "expected_reason"),
    [
        ("wrong_signer", "product_chain"),
        ("extra_issuer_rdn", "product_chain"),
        ("ask_not_signed_by_the_pinned_ark", "product_chain"),
        ("ask_signed_by_the_ark_pinned_for_another_product", "product_chain"),
        ("ask_extra_issuer_rdn", "product_chain"),
        ("ask_issuer_lacks_an_rdn_of_the_ark_subject", "product_chain"),
        ("ask_issuer_differs_from_the_ark_subject_in_one_value", "product_chain"),
        ("ark_pinned_under_the_name_of_another_product", "product_chain"),
        ("no_ark_pinned_for_the_product", "product_chain"),
        ("non_canonical_hcl_b64", "platform_evidence_format"),
        ("version_0", "platform_evidence_format"),
        ("version_1", "platform_evidence_format"),
        ("version_2", None),
        ("version_3", None),
        ("version_4", None),
        ("version_5", None),
        ("version_5_mitigation_bit_set", None),
        ("version_5_another_mitigation_bit_set", None),
        ("version_2_cpuid_of_another_product", None),
        ("version_3_cpuid_of_another_product", "cpuid_product_mismatch"),
        ("version_4_cpuid_of_another_product", "cpuid_product_mismatch"),
        ("version_5_cpuid_of_another_product", "cpuid_product_mismatch"),
    ],
)
def test_appraise_collateral_verifies_vcek_issuer_and_signature_and_report_bounds(
    monkeypatch: pytest.MonkeyPatch, case: str, expected_reason: str | None
) -> None:
    import sys
    from types import ModuleType

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    milan, _ = packets()
    hcl_raw = base64.b64decode(milan["hcl_b64"])
    report_raw = bytearray(hcl_raw[32 : 32 + 1184])
    hwid = bytes(report_raw[s._CHIP_ID : s._CHIP_ID + 64])

    wcm_mod = ModuleType("wcm")
    certs_mod = ModuleType("wcm._certificates")
    snp_mod = ModuleType("wcm.snp")
    certs_mod.load_pem_certificate = (  # type: ignore[attr-defined]
        lambda pem, **kw: x509.load_pem_x509_certificate(pem)
    )
    snp_mod.extract_snp_report_from_hcl = (  # type: ignore[attr-defined]
        lambda hcl: hcl[32 : 32 + 1184]
    )
    monkeypatch.setitem(sys.modules, "wcm", wcm_mod)
    monkeypatch.setitem(sys.modules, "wcm._certificates", certs_mod)
    monkeypatch.setitem(sys.modules, "wcm.snp", snp_mod)

    ark_key = ec.generate_private_key(ec.SECP384R1())
    ask_key = ec.generate_private_key(ec.SECP384R1())
    wrong_ask_key = ec.generate_private_key(ec.SECP384R1())
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    ark_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Milan")])
    ask_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-Milan")])
    extra_issuer_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "SEV-Milan"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Other"),
        ]
    )
    vcek_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-VCEK")])
    extra_ark_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Milan"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Other"),
        ]
    )
    pinned_ark_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Milan"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Pinned"),
        ]
    )
    genoa_ark_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Genoa")])
    genoa_ark_key = ec.generate_private_key(ec.SECP384R1())

    def _build_ark(subject: x509.Name, key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
            .sign(key, hashes.SHA384())
        )

    def _pinning(
        arks: dict[str, x509.Certificate],
        crl_issuer: x509.Name | None = None,
        floor: s.TcbFloor = FLOOR,
    ) -> s.CollateralPolicy:
        """These ARKs pinned; the CRL is issued under `crl_issuer` when one is given."""
        crl = crl_der
        if crl_issuer is not None:
            crl = (
                x509.CertificateRevocationListBuilder()
                .issuer_name(crl_issuer)
                .last_update(NOW - timedelta(hours=1))
                .next_update(NOW + timedelta(days=7))
                .sign(ark_key, hashes.SHA384())
                .public_bytes(serialization.Encoding.DER)
            )
        return s.CollateralPolicy(floors={"Milan": floor}, arks=arks, crls={"Milan": crl})

    def _build_ask(issuer: x509.Name, signer: ec.EllipticCurvePrivateKey) -> str:
        return (
            x509.CertificateBuilder()
            .subject_name(ask_name)
            .issuer_name(issuer)
            .public_key(ask_key.public_key())
            .serial_number(2)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
            .sign(signer, hashes.SHA384())
            .public_bytes(serialization.Encoding.PEM)
            .decode("ascii")
        )

    ark_cert = (
        x509.CertificateBuilder()
        .subject_name(ark_name)
        .issuer_name(ark_name)
        .public_key(ark_key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(ark_key, hashes.SHA384())
    )
    ask_cert = (
        x509.CertificateBuilder()
        .subject_name(ask_name)
        .issuer_name(ark_name)
        .public_key(ask_key.public_key())
        .serial_number(2)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(ark_key, hashes.SHA384())
    )
    crl_der = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ark_name)
        .last_update(NOW - timedelta(hours=1))
        .next_update(NOW + timedelta(days=7))
        .sign(ark_key, hashes.SHA384())
        .public_bytes(serialization.Encoding.DER)
    )
    ask_pem = ask_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pol = s.CollateralPolicy(
        floors={"Milan": FLOOR},
        arks={"Milan": ark_cert},
        crls={"Milan": crl_der},
    )

    def _build_vcek(issuer: x509.Name, signer: ec.EllipticCurvePrivateKey) -> str:
        return (
            x509.CertificateBuilder()
            .subject_name(vcek_name)
            .issuer_name(issuer)
            .public_key(vcek_key.public_key())
            .serial_number(3)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
            .add_extension(
                x509.UnrecognizedExtension(
                    ObjectIdentifier(s._VCEK_OIDS["bootloader"]), b"\x02\x01\x04"
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._VCEK_OIDS["tee"]), b"\x02\x01\x00"),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._VCEK_OIDS["snp"]), b"\x02\x01\x18"),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(
                    ObjectIdentifier(s._VCEK_OIDS["microcode"]), b"\x02\x02\x00\xdb"
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(s._HWID_OID), hwid),
                critical=False,
            )
            .sign(signer, hashes.SHA384())
            .public_bytes(serialization.Encoding.PEM)
            .decode("ascii")
        )

    valid_pkt = {
        "hcl_b64": milan["hcl_b64"],
        "vcek_pem": _build_vcek(ask_name, ask_key),
        "intermediates_pem": [ask_pem],
    }
    assert s.appraise_collateral(valid_pkt, pol, now=NOW)["product"] == "Milan"

    bad_pol = pol
    # The report as captured is version 3, and its mitigation vector is clear. Under a floor it
    # meets, the mitigation alone decides the verdict. Each entry: os_mitigation, status, reasons.
    unproven = ("unproven_report_version", "contraindicated", ["os_mitigation_unproven"])
    absent = ("absent", "contraindicated", ["os_mitigation_absent"])
    accepted = {
        "version_2": unproven,
        "version_3": unproven,
        "version_4": unproven,
        "version_5": absent,
        "version_5_mitigation_bit_set": ("proved", "affirming", []),
        "version_5_another_mitigation_bit_set": absent,
        "version_2_cpuid_of_another_product": unproven,
    }
    if case == "wrong_signer":
        bad_pkt = {**valid_pkt, "vcek_pem": _build_vcek(ask_name, wrong_ask_key)}
    elif case == "extra_issuer_rdn":
        bad_pkt = {**valid_pkt, "vcek_pem": _build_vcek(extra_issuer_name, ask_key)}
    elif case == "ask_not_signed_by_the_pinned_ark":
        bad_pkt = {**valid_pkt, "intermediates_pem": [_build_ask(ark_name, wrong_ask_key)]}
    elif case == "ask_signed_by_the_ark_pinned_for_another_product":
        bad_pkt = {**valid_pkt, "intermediates_pem": [_build_ask(ark_name, genoa_ark_key)]}
        bad_pol = _pinning({"Milan": ark_cert, "Genoa": _build_ark(genoa_ark_name, genoa_ark_key)})
    elif case == "ask_extra_issuer_rdn":
        bad_pkt = {**valid_pkt, "intermediates_pem": [_build_ask(extra_ark_name, ark_key)]}
    elif case == "ask_issuer_lacks_an_rdn_of_the_ark_subject":
        # In these three the CRL is issued under the pinned ARK's name, so that the check the case
        # is about is the only one between the packet and a result.
        bad_pkt = valid_pkt
        bad_pol = _pinning({"Milan": _build_ark(pinned_ark_name, ark_key)}, pinned_ark_name)
    elif case == "ask_issuer_differs_from_the_ark_subject_in_one_value":
        bad_pkt = {**valid_pkt, "intermediates_pem": [_build_ask(extra_ark_name, ark_key)]}
        bad_pol = _pinning({"Milan": _build_ark(pinned_ark_name, ark_key)}, pinned_ark_name)
    elif case == "ark_pinned_under_the_name_of_another_product":
        bad_pkt = {**valid_pkt, "intermediates_pem": [_build_ask(genoa_ark_name, ark_key)]}
        bad_pol = _pinning({"Milan": _build_ark(genoa_ark_name, ark_key)}, genoa_ark_name)
    elif case == "no_ark_pinned_for_the_product":
        # The chain's own ARK is pinned, for another product line only.
        bad_pkt = valid_pkt
        bad_pol = _pinning({"Genoa": ark_cert})
    elif case == "non_canonical_hcl_b64":
        bad_pkt = {**valid_pkt, "hcl_b64": milan["hcl_b64"][:-2] + "B="}
    else:
        version = int(case.split("_")[1])
        versioned_hcl = bytearray(hcl_raw)
        versioned_hcl[32 + s._VERSION : 32 + s._VERSION + 4] = version.to_bytes(4, "little")
        if case.endswith("_cpuid_of_another_product"):
            versioned_hcl[32 + s._CPUID : 32 + s._CPUID + 2] = bytes(s.PRODUCTS["Genoa"])
        if case.endswith("_another_mitigation_bit_set"):
            versioned_hcl[32 + s._CURRENT_MIT] |= 1 << 0
        elif case.endswith("_mitigation_bit_set"):
            versioned_hcl[32 + s._CURRENT_MIT] |= 1 << 2
        versioned_pkt = {
            **valid_pkt,
            "hcl_b64": base64.b64encode(bytes(versioned_hcl)).decode("ascii"),
        }
        if expected_reason is None:
            # The report's SNP SVN is 0x18, below FLOOR's and equal to this one.
            met = _pinning({"Milan": ark_cert}, floor=dataclasses.replace(FLOOR, snp=0x18))
            appraised = s.appraise_collateral(versioned_pkt, met, now=NOW)
            assert appraised["report_version"] == version
            got = (appraised["os_mitigation"], appraised["status"], appraised["reasons"])
            assert got == accepted[case]
            return
        bad_pkt = versioned_pkt
    with pytest.raises(s.CollateralDenied, match=f"^{expected_reason}$"):
        s.appraise_collateral(bad_pkt, bad_pol, now=NOW)


@pytest.mark.parametrize(
    ("now", "max_age", "accepted"),
    [
        # max_age None is max_age not given: the default, 300.
        (1, None, True),
        (9_007_199_254_740_991 - 300, None, True),
        (9_007_199_254_740_991 - 300 + 1, None, False),
        (9_007_199_254_740_991 - 86400, 86400, True),
        (9_007_199_254_740_991 - 86400 + 1, 86400, False),
        (9_007_199_254_740_991 - 1, 1, True),
        (9_007_199_254_740_991 - 1 + 1, 1, False),
        (1_790_683_200, 86401, False),
        (1_790_683_200, 0, False),
        (1_790_683_200, -1, False),
        (1_790_683_200, True, False),
        (True, None, False),
        ("1790683200", None, False),
    ],
)
def test_tcb_component_takes_now_and_max_age_at_the_ends_of_their_ranges(
    now: object, max_age: int | None, accepted: bool
) -> None:
    """The first second, the last that leaves fresh_until a safe integer, and the one after.

    Then max_age at its smallest and outside its range, a bool given for each of the two, and
    a string given for now.
    """
    milan, _ = packets()
    age = {} if max_age is None else {"max_age": max_age}

    def component() -> object:
        return s.tcb_component(
            {"profile": s.PROFILE, "status": "affirming", "reasons": []},
            milan,
            instance="azure-vm/test",
            authority="https://verifier.example.test",
            now=now,
            **age,
        )

    if accepted:
        made = component()
        fresh_until = now + (300 if max_age is None else max_age)
        assert (made.appraised_at, made.fresh_until) == (now, fresh_until)  # type: ignore[attr-defined]
    else:
        with pytest.raises(s.CollateralDenied, match="^clock_or_age$"):
            component()


@pytest.mark.parametrize(
    ("bad_now", "bad_appraisal", "expected_reason"),
    [
        (0, {"profile": s.PROFILE, "status": "affirming", "reasons": []}, "clock_or_age"),
        (
            9_007_199_254_740_991,
            {"profile": s.PROFILE, "status": "affirming", "reasons": []},
            "clock_or_age",
        ),
        (
            1790683200,
            {"status": "affirming", "reasons": []},
            "component_inputs",
        ),
        (
            1790683200,
            {"profile": "other-profile", "status": "affirming", "reasons": []},
            "component_inputs",
        ),
    ],
)
def test_tcb_component_rejects_zero_or_overflow_now_and_wrong_profile(
    bad_now: int, bad_appraisal: dict[str, object], expected_reason: str
) -> None:
    milan, _ = packets()
    with pytest.raises(s.CollateralDenied, match=f"^{expected_reason}$"):
        s.tcb_component(
            bad_appraisal,
            milan,
            instance="azure-vm/test",
            authority="https://verifier.example.test",
            now=bad_now,
        )


# What the signature check cannot verify, as (issuer key kind, part of the chain, defect, reason).
# A signature defect names the certificate or CRL that carries the signature. A key defect names
# the issuer certificate whose own key it is: the ASK for the VCEK, the ARK for the ASK.
_SIGNED_PARTS = (("vcek", "product_chain"), ("ask", "product_chain"), ("crl", "crl_signature"))
_UNVERIFIABLE = (
    [
        (issuer_keys, part, defect, reason)
        for issuer_keys in ("ec", "rsa")
        for part, reason in _SIGNED_PARTS
        for defect in (
            "ed25519_signature",
            "ed448_signature",
            "unknown_signature_algorithm",
            "id_alg_unsigned_identifier",
        )
    ]
    + [
        ("rsa", part, defect, reason)
        for part, reason in _SIGNED_PARTS
        for defect in ("pss_unknown_mask_function", "pss_unknown_mask_hash")
    ]
    + [("rsa", part, "pss_outer_parameters_absent", "product_chain") for part in ("vcek", "ask")]
    + [
        (issuer_keys, part, "outer_identifier_id_alg_unsigned", "product_chain")
        for issuer_keys in ("ec", "rsa")
        for part in ("vcek", "ask")
    ]
    + [
        ("ec", part, defect, "product_chain")
        for part in ("ask", "ark")
        for defect in (
            "key_of_unknown_algorithm",
            "key_point_off_the_curve",
            "key_neither_rsa_nor_ec",
        )
    ]
    + [
        ("rsa", part, "rsa_key_too_small_for_the_pss_digest", "product_chain")
        for part in ("ask", "ark")
    ]
)


@pytest.mark.parametrize(("issuer_keys", "part", "defect", "expected_reason"), _UNVERIFIABLE)
def test_appraise_collateral_denies_what_its_signature_check_cannot_verify(
    monkeypatch: pytest.MonkeyPatch,
    issuer_keys: str,
    part: str,
    defect: str,
    expected_reason: str,
) -> None:
    """One part of an otherwise valid chain leaves a signature that cannot be verified.

    The VCEK, the ASK or the CRL carries an Ed25519 or an Ed448 signature; or a signature whose
    algorithm identifier was changed after signing, to one the library does not know or to
    id-alg-unsigned, which it maps to no hash; or an RSASSA-PSS signature whose mask generation
    function, or the hash that function uses, was changed after signing to one the library does
    not know. Or the VCEK or the ASK carries its issuer's own signature under an outer identifier
    changed after signing: to id-alg-unsigned, under an EC and under an RSA issuer, or to
    RSASSA-PSS without its parameters, under an RSA issuer. Or the ASK or the ARK carries an EC
    key relabelled as an unknown algorithm, an EC point that is not on its curve, an RSA key too
    small for the digest of an RSASSA-PSS signature, or a key that is neither RSA nor EC. Each
    is denied with the reason a forged signature gets, and no other exception leaves
    appraise_collateral.
    """
    import sys
    from types import ModuleType

    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    milan, _ = packets()
    report = base64.b64decode(milan["hcl_b64"])[32 : 32 + 1184]
    reported = s._tcb(report[s._REPORTED_TCB : s._REPORTED_TCB + 8])

    wcm_mod = ModuleType("wcm")
    certs_mod = ModuleType("wcm._certificates")
    snp_mod = ModuleType("wcm.snp")
    certs_mod.load_pem_certificate = (  # type: ignore[attr-defined]
        lambda pem, **kw: x509.load_pem_x509_certificate(pem)
    )
    snp_mod.extract_snp_report_from_hcl = (  # type: ignore[attr-defined]
        lambda hcl: hcl[32 : 32 + 1184]
    )
    monkeypatch.setitem(sys.modules, "wcm", wcm_mod)
    monkeypatch.setitem(sys.modules, "wcm._certificates", certs_mod)
    monkeypatch.setitem(sys.modules, "wcm.snp", snp_mod)

    IssuerKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    Builder = x509.CertificateBuilder | x509.CertificateRevocationListBuilder
    der_encoding = serialization.Encoding.DER
    # DER object identifiers: ecdsa-with-SHA384, sha384WithRSAEncryption, id-RSASSA-PSS, id-mgf1,
    # id-sha384, id-ecPublicKey and id-alg-unsigned.
    ecdsa_with_sha384 = bytes.fromhex("06082a8648ce3d040303")
    sha384_with_rsa = bytes.fromhex("06092a864886f70d01010c")
    rsassa_pss = bytes.fromhex("06092a864886f70d01010a")
    mgf1 = bytes.fromhex("06092a864886f70d010108")
    sha384 = bytes.fromhex("0609608648016503040202")
    ec_public_key = bytes.fromhex("06072a8648ce3d0201")
    id_alg_unsigned = bytes.fromhex("06082b06010505070624")

    def issuer_key() -> IssuerKey:
        if issuer_keys == "ec":
            return ec.generate_private_key(ec.SECP384R1())
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    ark_key, ask_key = issuer_key(), issuer_key()
    vcek_key = ec.generate_private_key(ec.SECP384R1())
    another_key = ec.generate_private_key(ec.SECP384R1())
    # 256 bits, fewer than the 400 an RSASSA-PSS signature needs for a SHA-384 digest: verifying
    # one under it raises.
    small_rsa_key = rsa.RSAPublicNumbers(65537, (1 << 255) + 1).public_key()
    ed25519_key = ed25519.Ed25519PrivateKey.generate()
    hashless = {
        "ed25519_signature": ed25519_key,
        "ed448_signature": ed448.Ed448PrivateKey.generate(),
    }
    ark_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ARK-Milan")])
    ask_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-Milan")])
    vcek_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SEV-VCEK")])

    def renamed(
        der: bytes,
        identifier: bytes,
        times: int,
        to: bytes | None = None,
        only: tuple[int, ...] = (),
    ) -> bytes:
        """The same DER with one object identifier changed wherever it stands.

        Or, with `only`, at those of the places it stands, counted from 1. To `to`, of the same
        length, or else to itself with 127 as its last arc. The change is made after signing, so
        the signature no longer covers the bytes it stands on.
        """
        assert der.count(identifier) == times, (defect, der.count(identifier))
        new = to or identifier[:-1] + b"\x7f"
        pieces = der.split(identifier)
        return pieces[0] + b"".join(
            (new if not only or place in only else identifier) + piece
            for place, piece in enumerate(pieces[1:], 1)
        )

    def with_outer_algorithm(der: bytes, identifier: bytes, to: bytes) -> bytes:
        """The same certificate with its outer signature algorithm replaced by `to` alone.

        The outer algorithm is the last place `identifier` stands, and the signature does not
        cover it, so the signature stays the issuer's own. The one length written again is the
        outermost. Not for a CRL: the library does not load one whose two signature algorithms
        differ.
        """
        start = der.rindex(identifier) - 2
        end = start + 2 + der[start + 1]
        rest = der[4:start] + bytes([0x30, len(to)]) + to + der[end:]
        assert der[:2] == b"\x30\x82" and der[start] == 0x30 and len(rest) > 0xFF, defect
        return der[:2] + len(rest).to_bytes(2, "big") + rest

    def signed(builder: Builder, issuer: IssuerKey, how: str) -> bytes:
        """Sign as `issuer` does, unless `how` names a signature defect. Returns DER."""
        if how in hashless:
            return builder.sign(hashless[how], None).public_bytes(der_encoding)
        if how == "id_alg_unsigned_identifier":
            der = builder.sign(another_key, hashes.SHA384()).public_bytes(der_encoding)
            return renamed(der, ecdsa_with_sha384, 2, id_alg_unsigned)
        if how == "outer_identifier_id_alg_unsigned":
            # ECDSA, or PKCS #1 v1.5 under an RSA issuer: a signature that verifies with SHA-384
            # once the outer identifier is ignored.
            der = builder.sign(issuer, hashes.SHA384()).public_bytes(der_encoding)
            label = sha384_with_rsa if isinstance(issuer, rsa.RSAPrivateKey) else ecdsa_with_sha384
            return with_outer_algorithm(der, label, id_alg_unsigned)
        if isinstance(issuer, rsa.RSAPrivateKey):
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
            der = builder.sign(issuer, hashes.SHA384(), rsa_padding=pss).public_bytes(der_encoding)
            algorithm = rsassa_pss
        else:
            der = builder.sign(issuer, hashes.SHA384()).public_bytes(der_encoding)
            algorithm = ecdsa_with_sha384
        # A certificate and a CRL each name their signature algorithm in two places.
        if how == "unknown_signature_algorithm":
            return renamed(der, algorithm, 2)
        if how == "pss_unknown_mask_function":
            return renamed(der, mgf1, 2)
        if how == "pss_unknown_mask_hash":
            # id-sha384 stands four times: the hash and the mask function's hash, in two places.
            return renamed(der, sha384, 4, only=(2, 4))
        if how == "pss_outer_parameters_absent":
            return with_outer_algorithm(der, rsassa_pss, rsassa_pss)
        return der

    def with_own_key(der: bytes, how: str) -> bytes:
        """The certificate as it is, unless `how` names a defect of the key it carries."""
        if how == "key_of_unknown_algorithm":
            return renamed(der, ec_public_key, 1)
        if how == "key_point_off_the_curve":
            # The uncompressed P-384 point follows 03 62 00 04; change the first byte of x.
            at = der.index(bytes.fromhex("03620004"), der.index(ec_public_key)) + 4
            return der[:at] + bytes([der[at] ^ 0xFF]) + der[at + 1 :]
        return der

    def certificate(
        subject: x509.Name,
        issuer_name: x509.Name,
        public_key: ec.EllipticCurvePublicKey | rsa.RSAPublicKey | ed25519.Ed25519PublicKey,
        issuer: IssuerKey,
        how: str,
        extensions: list[tuple[str, bytes]] | None = None,
    ) -> bytes:
        if how == "rsa_key_too_small_for_the_pss_digest":
            public_key = small_rsa_key
        if how == "key_neither_rsa_nor_ec":
            public_key = ed25519_key.public_key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_name)
            .public_key(public_key)
            .serial_number(2)
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=30))
        )
        for oid, value in extensions or []:
            builder = builder.add_extension(
                x509.UnrecognizedExtension(ObjectIdentifier(oid), value), critical=False
            )
        return with_own_key(signed(builder, issuer, how), how)

    def pem(der: bytes) -> str:
        body = base64.encodebytes(der).decode("ascii")
        return f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n"

    def der_small_uint(value: int) -> bytes:
        return b"\x02\x01" + bytes([value]) if value < 0x80 else b"\x02\x02\x00" + bytes([value])

    vcek_extensions = [(oid, der_small_uint(reported[name])) for name, oid in s._VCEK_OIDS.items()]
    vcek_extensions.append((s._HWID_OID, report[s._CHIP_ID : s._CHIP_ID + 64]))

    def chain(bad: str | None) -> tuple[dict[str, object], s.CollateralPolicy]:
        """A valid packet and policy, or the same with the defect in the part named."""

        def how(name: str) -> str:
            return defect if name == bad else "as the issuer signs"

        ark = certificate(ark_name, ark_name, ark_key.public_key(), ark_key, how("ark"))
        ask = certificate(ask_name, ark_name, ask_key.public_key(), ark_key, how("ask"))
        vcek = certificate(
            vcek_name, ask_name, vcek_key.public_key(), ask_key, how("vcek"), vcek_extensions
        )
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ark_name)
            .last_update(NOW - timedelta(hours=1))
            .next_update(NOW + timedelta(days=7))
        )
        packet: dict[str, object] = {
            "hcl_b64": milan["hcl_b64"],
            "vcek_pem": pem(vcek),
            "intermediates_pem": [pem(ask)],
        }
        pol = s.CollateralPolicy(
            floors={"Milan": FLOOR},
            arks={"Milan": x509.load_der_x509_certificate(ark)},
            crls={"Milan": signed(crl, ark_key, how("crl"))},
        )
        return packet, pol

    packet, pol = chain(None)
    assert s.appraise_collateral(packet, pol, now=NOW)["product"] == "Milan"

    packet, pol = chain(part)
    with pytest.raises(s.CollateralDenied, match=f"^{expected_reason}$"):
        s.appraise_collateral(packet, pol, now=NOW)
