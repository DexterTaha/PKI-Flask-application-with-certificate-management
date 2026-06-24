from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

from pki_paths import (
    DB_PATH,
    FLASK_UPLOAD_DIR,
    INTERMEDIATE_CA_DIR,
    INTERMEDIATE_CERT,
    INTERMEDIATE_CHAIN,
    INTERMEDIATE_CONFIG,
    INTERMEDIATE_CRL,
    INTERMEDIATE_CSR,
    INTERMEDIATE_KEY,
    LEAF_DIR,
    PROJECT_ROOT,
    ROOT_CA_DIR,
    ROOT_CERT,
    ROOT_CHAIN,
    ROOT_CONFIG,
    ROOT_CRL,
    ROOT_KEY,
)
from storage import get_certificate_by_id, init_db, list_certificates, mark_revoked, summary, upsert_certificate


def _resolve_openssl() -> str:
    candidates = [
        os.environ.get("OPENSSL_BIN"),
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        "openssl",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        if candidate == "openssl":
            return candidate
        if Path(candidate).exists():
            return candidate
    return "openssl"


OPENSSL = _resolve_openssl()


def ensure_layout() -> None:
    required_directories = [
        ROOT_CA_DIR / "certs",
        ROOT_CA_DIR / "crl",
        ROOT_CA_DIR / "csr",
        ROOT_CA_DIR / "newcerts",
        ROOT_CA_DIR / "private",
        INTERMEDIATE_CA_DIR / "certs",
        INTERMEDIATE_CA_DIR / "crl",
        INTERMEDIATE_CA_DIR / "csr",
        INTERMEDIATE_CA_DIR / "newcerts",
        INTERMEDIATE_CA_DIR / "private",
        LEAF_DIR,
        FLASK_UPLOAD_DIR,
        DB_PATH.parent,
    ]
    for directory in required_directories:
        directory.mkdir(parents=True, exist_ok=True)

    for file_path in [
        ROOT_CA_DIR / "index.txt",
        ROOT_CA_DIR / "index.txt.attr",
        ROOT_CA_DIR / "serial",
        ROOT_CA_DIR / "crlnumber",
        INTERMEDIATE_CA_DIR / "index.txt",
        INTERMEDIATE_CA_DIR / "index.txt.attr",
        INTERMEDIATE_CA_DIR / "serial",
        INTERMEDIATE_CA_DIR / "crlnumber",
    ]:
        if not file_path.exists():
            file_path.parent.mkdir(parents=True, exist_ok=True)
            if file_path.name.endswith(".txt"):
                file_path.touch()
            elif file_path.name.endswith(".attr"):
                file_path.write_text("unique_subject = no\n", encoding="utf-8")
            else:
                file_path.write_text("1000\n", encoding="utf-8")

    init_db()


def _run_openssl(arguments: list[str]) -> subprocess.CompletedProcess[str]:
    process = subprocess.run(
        arguments,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        raise RuntimeError(
            "OpenSSL command failed\n"
            f"Command: {' '.join(arguments)}\n"
            f"STDOUT: {process.stdout.strip()}\n"
            f"STDERR: {process.stderr.strip()}"
        )
    return process


def _set_private_permissions(path: Path) -> None:
    if path.exists():
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass


def _relative_path(path: Path | None) -> str | None:
    if path is None:
        return None
    return path.relative_to(PROJECT_ROOT).as_posix()


def _subject(common_name: str, organizational_unit: str = "Leaf") -> str:
    sanitized = common_name.replace("\\", "\\\\").replace("/", "\\/")
    return f"/C=US/ST=Lab/L=PKI Lab/O=PKI/OU={organizational_unit}/CN={sanitized}"


def _certificate_details(cert_path: Path) -> dict[str, str]:
    process = _run_openssl([
        OPENSSL,
        "x509",
        "-in",
        str(cert_path),
        "-noout",
        "-subject",
        "-issuer",
        "-serial",
        "-startdate",
        "-enddate",
    ])
    details: dict[str, str] = {}
    for line in process.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            details[key.strip()] = value.strip()
    return details


def _record_certificate(
    *,
    label: str,
    cn: str,
    cert_type: str,
    category: str,
    cert_path: Path,
    key_path: Path | None = None,
    csr_path: Path | None = None,
    revoked: bool = False,
) -> None:
    metadata = _certificate_details(cert_path)
    upsert_certificate(
        {
            "label": label,
            "cn": cn,
            "cert_type": cert_type,
            "category": category,
            "subject": metadata.get("subject"),
            "issuer": metadata.get("issuer"),
            "serial": metadata.get("serial"),
            "certificate_path": _relative_path(cert_path),
            "key_path": _relative_path(key_path),
            "csr_path": _relative_path(csr_path),
            "revoked": int(revoked),
        }
    )


def _build_intermediate_chain() -> None:
    if INTERMEDIATE_CERT.exists() and ROOT_CERT.exists():
        with INTERMEDIATE_CHAIN.open("w", encoding="utf-8") as bundle:
            bundle.write(INTERMEDIATE_CERT.read_text(encoding="utf-8"))
            bundle.write("\n")
            bundle.write(ROOT_CERT.read_text(encoding="utf-8"))


def _build_root_chain() -> None:
    if ROOT_CERT.exists():
        shutil.copyfile(ROOT_CERT, ROOT_CHAIN)


def generate_root_ca() -> dict:
    ensure_layout()
    if ROOT_KEY.exists() and ROOT_CERT.exists():
        _record_certificate(
            label="root-ca",
            cn="PKI Root CA",
            cert_type="ca",
            category="root",
            cert_path=ROOT_CERT,
            key_path=ROOT_KEY,
        )
        _build_root_chain()
        return {"status": "exists", "message": "Root CA already exists."}

    _run_openssl([
        OPENSSL,
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:4096",
        "-out",
        str(ROOT_KEY),
    ])
    _set_private_permissions(ROOT_KEY)
    _run_openssl([
        OPENSSL,
        "req",
        "-config",
        str(ROOT_CONFIG),
        "-key",
        str(ROOT_KEY),
        "-new",
        "-x509",
        "-sha256",
        "-days",
        "3650",
        "-extensions",
        "v3_ca",
        "-out",
        str(ROOT_CERT),
    ])
    _build_root_chain()
    _record_certificate(
        label="root-ca",
        cn="PKI Root CA",
        cert_type="ca",
        category="root",
        cert_path=ROOT_CERT,
        key_path=ROOT_KEY,
    )
    return {"status": "created", "message": "Root CA generated successfully."}


def generate_intermediate_ca() -> dict:
    ensure_layout()
    if not (ROOT_KEY.exists() and ROOT_CERT.exists()):
        generate_root_ca()

    if INTERMEDIATE_KEY.exists() and INTERMEDIATE_CSR.exists() and INTERMEDIATE_CERT.exists():
        _record_certificate(
            label="intermediate-ca",
            cn="PKI Intermediate CA",
            cert_type="ca",
            category="intermediate",
            cert_path=INTERMEDIATE_CERT,
            key_path=INTERMEDIATE_KEY,
            csr_path=INTERMEDIATE_CSR,
        )
        _build_intermediate_chain()
        return {"status": "exists", "message": "Intermediate CA already exists."}

    _run_openssl([
        OPENSSL,
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:4096",
        "-out",
        str(INTERMEDIATE_KEY),
    ])
    _set_private_permissions(INTERMEDIATE_KEY)
    _run_openssl([
        OPENSSL,
        "req",
        "-config",
        str(INTERMEDIATE_CONFIG),
        "-new",
        "-sha256",
        "-key",
        str(INTERMEDIATE_KEY),
        "-out",
        str(INTERMEDIATE_CSR),
    ])
    _run_openssl([
        OPENSSL,
        "ca",
        "-batch",
        "-config",
        str(ROOT_CONFIG),
        "-extensions",
        "v3_intermediate_ca",
        "-days",
        "1825",
        "-in",
        str(INTERMEDIATE_CSR),
        "-out",
        str(INTERMEDIATE_CERT),
    ])
    _build_intermediate_chain()
    _record_certificate(
        label="intermediate-ca",
        cn="PKI Intermediate CA",
        cert_type="ca",
        category="intermediate",
        cert_path=INTERMEDIATE_CERT,
        key_path=INTERMEDIATE_KEY,
        csr_path=INTERMEDIATE_CSR,
    )
    return {"status": "created", "message": "Intermediate CA generated successfully."}


def generate_leaf_certificate(common_name: str, cert_type: str) -> dict:
    ensure_layout()
    if cert_type not in {"server", "client"}:
        raise ValueError("cert_type must be server or client")

    if not (INTERMEDIATE_KEY.exists() and INTERMEDIATE_CERT.exists()):
        generate_intermediate_ca()

    key_path = LEAF_DIR / f"{cert_type}.key.pem"
    csr_path = LEAF_DIR / f"{cert_type}.csr.pem"
    cert_path = LEAF_DIR / f"{cert_type}.cert.pem"
    extension_name = "server_cert" if cert_type == "server" else "client_cert"

    _run_openssl([
        OPENSSL,
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        str(key_path),
    ])
    _set_private_permissions(key_path)
    _run_openssl([
        OPENSSL,
        "req",
        "-new",
        "-sha256",
        "-key",
        str(key_path),
        "-out",
        str(csr_path),
        "-subj",
        _subject(common_name),
    ])
    _run_openssl([
        OPENSSL,
        "ca",
        "-batch",
        "-config",
        str(INTERMEDIATE_CONFIG),
        "-extensions",
        extension_name,
        "-days",
        "365",
        "-in",
        str(csr_path),
        "-out",
        str(cert_path),
    ])
    _build_intermediate_chain()
    _record_certificate(
        label=f"{cert_type}:{common_name}",
        cn=common_name,
        cert_type=cert_type,
        category="leaf",
        cert_path=cert_path,
        key_path=key_path,
        csr_path=csr_path,
    )
    return {
        "status": "created",
        "message": f"{cert_type.title()} certificate generated successfully.",
        "certificate_path": _relative_path(cert_path),
    }


def revoke_certificate(record_id: int) -> dict:
    ensure_layout()
    record = get_certificate_by_id(record_id)
    if record is None:
        raise ValueError("Certificate record not found")

    certificate_path = PROJECT_ROOT / record["certificate_path"]
    if not certificate_path.exists():
        raise FileNotFoundError(str(certificate_path))

    _run_openssl([
        OPENSSL,
        "ca",
        "-config",
        str(INTERMEDIATE_CONFIG),
        "-revoke",
        str(certificate_path),
    ])
    mark_revoked(record["certificate_path"])
    return {"status": "revoked", "message": "Certificate revoked successfully."}


def generate_crl() -> dict:
    ensure_layout()
    _run_openssl([
        OPENSSL,
        "ca",
        "-config",
        str(INTERMEDIATE_CONFIG),
        "-gencrl",
        "-out",
        str(INTERMEDIATE_CRL),
    ])
    return {"status": "created", "message": "CRL generated successfully."}


def verify_certificate_chain(certificate_path: Path, chain_path: Path | None = None) -> dict:
    ensure_layout()
    if chain_path is None:
        chain_path = INTERMEDIATE_CHAIN if INTERMEDIATE_CHAIN.exists() else ROOT_CERT

    command = [
        OPENSSL,
        "verify",
        "-CAfile",
        str(chain_path),
    ]
    if INTERMEDIATE_CRL.exists():
        command.extend(["-crl_check", "-CRLfile", str(INTERMEDIATE_CRL)])
    command.append(str(certificate_path))
    process = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "ok": process.returncode == 0,
        "returncode": process.returncode,
        "stdout": process.stdout.strip(),
        "stderr": process.stderr.strip(),
        "command": " ".join(command),
    }


def project_status() -> dict:
    ensure_layout()
    counts = summary()
    return {
        **counts,
        "root_ready": ROOT_KEY.exists() and ROOT_CERT.exists(),
        "intermediate_ready": INTERMEDIATE_KEY.exists() and INTERMEDIATE_CERT.exists(),
        "leaf_ready": any((LEAF_DIR / name).exists() for name in ["server.cert.pem", "client.cert.pem"]),
        "crl_ready": INTERMEDIATE_CRL.exists(),
    }


def certificates() -> list:
    return list_certificates()


def update_permissions_for_generated_files() -> None:
    for generated_file in [ROOT_KEY, INTERMEDIATE_KEY, LEAF_DIR / "server.key.pem", LEAF_DIR / "client.key.pem"]:
        _set_private_permissions(generated_file)
