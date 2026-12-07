"""Private PKI for the loopback OT lab only. Never modify OS trust stores.

CA signing keys are discarded after enrollment, so renewal needs a fresh PKI.
Listeners must check each peer's DER SHA-256 fingerprint against identities.json
in addition to verifying TLS. Offline removals take effect when listeners reload
the registry (e.g. on restart); they are not TLS-level certificate revocations.
"""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import tempfile


_WORKLOADS = {"scada", "hmi", "eng", "hmi-control"}
_CA_SUBJECTS = {
    "web-ca": "OT Lab HTTPS CA",
    "ot-server-ca": "OT Lab Server CA",
    "ot-client-ca": "OT Lab Client CA",
}


def runtime_dir():
    """Select an absolute path without creating or following the runtime dir."""
    override = os.environ.get("OT_LAB_DIR")
    if override:
        return Path(override).expanduser().absolute()
    return Path(__file__).resolve().parent.parent / ".ot-lab"


def _verify_private(path, *, directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(exc.errno, "Missing lab path; initialize the lab first", path) from exc
    is_kind = stat.S_ISDIR if directory else stat.S_ISREG
    kind = "directory" if directory else "regular file"
    if not is_kind(info.st_mode):
        raise ValueError(f"{path} must be a real {kind}, not a symlink")
    mode = 0o700 if directory else 0o600
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
        raise PermissionError(f"{path} must be owned by the current user with mode {mode:04o}")


def verify_runtime_dir(root):
    """Require a current-user-owned 0700 directory without following a symlink."""
    _verify_private(Path(root), directory=True)


def _pki_dir(root):
    root = Path(root)
    verify_runtime_dir(root)
    pki = root / "pki"
    _verify_private(pki, directory=True)
    return pki


def _verify_server_name(name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        raise ValueError(f"Invalid lab server name: {name!r}")


def _openssl(*args):
    try:
        subprocess.run(
            ["openssl", *args], check=True, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, umask=0o077,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("The OpenSSL CLI is required to initialize the lab PKI") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"OpenSSL {args[0]} failed: {exc.stderr.strip()}") from exc


def _enroll(pki, signing, server_ips):
    req_config = signing / "req.cnf"
    req_config.write_text("[req]\ndistinguished_name = dn\n[dn]\n", encoding="ascii")
    req = (
        "req", "-config", req_config, "-batch", "-new", "-sha256", "-nodes",
        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    )
    for ca, subject in _CA_SUBJECTS.items():
        _openssl(
            *req, "-x509", "-days", "365", "-subj", f"/CN={subject}",
            "-keyout", signing / f"{ca}.key", "-out", pki / f"{ca}.pem",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )

    csr = signing / "leaf.csr"
    extensions = signing / "leaf.cnf"

    def issue_leaf(name, ip=None):
        if ip is None:
            role, ca = "client", "ot-client-ca"
        else:
            role, ca = "server", "web-ca" if name == "HMI-WEB" else "ot-server-ca"
        cert = pki / f"{role}-{name}.pem"
        key = pki / f"{role}-{name}.key"
        _openssl(*req, "-subj", f"/CN={name}", "-keyout", key, "-out", csr)
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={role}Auth\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always\n"
            + (f"subjectAltName=IP:{ip}\n" if ip is not None else ""),
            encoding="ascii",
        )
        _openssl(
            "x509", "-req", "-in", csr, "-CA", pki / f"{ca}.pem",
            "-CAkey", signing / f"{ca}.key", "-set_serial", f"0x01{secrets.token_hex(16)}",
            "-out", cert, "-days", "30", "-sha256", "-extfile", extensions,
        )
        return cert

    for name, ip in sorted(server_ips.items()):
        issue_leaf(name, ip)
    identities = {}
    for name in sorted(_WORKLOADS):
        cert = issue_leaf(name)
        der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))
        identities[hashlib.sha256(der).hexdigest()] = name
    (pki / "identities.json").write_text(json.dumps(identities, indent=2) + "\n", encoding="ascii")


def init_pki(root, server_ips, workload_names):
    """Enroll loopback server and workload leaves in an existing private root.

    Idempotent: if PKI already exists, loads and returns the existing identity
    registry instead of re-enrolling.
    """
    root = Path(root)
    verify_runtime_dir(root)
    if not isinstance(server_ips, dict) or "HMI-WEB" not in server_ips:
        raise ValueError("server_ips must be a dictionary including HMI-WEB")
    ips = {}
    for name, ip in server_ips.items():
        _verify_server_name(name)
        try:
            if not isinstance(ip, str) or "%" in ip:
                raise ValueError
            address = ipaddress.ip_address(ip)
            if not (address.is_loopback or address.is_private):
                raise ValueError
        except ValueError as exc:
            raise ValueError(f"{name} must have a loopback or private IP address, got {ip!r}") from exc
        ips[name] = str(address)

    names_error = "workload_names must contain exactly scada, hmi, eng, and hmi-control"
    try:
        names = tuple(workload_names)
        if len(names) != len(_WORKLOADS) or set(names) != _WORKLOADS:
            raise ValueError(names_error)
    except TypeError as exc:
        raise ValueError(names_error) from exc

    pki = root / "pki"
    if os.path.lexists(pki):
        return load_identities(root)

    # Publish only completed enrollment, after removing the signing material.
    with tempfile.TemporaryDirectory(dir=root, prefix=".pki-") as work:
        staged = Path(work) / "pki"
        staged.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=work, prefix="sign-") as signing:
            _enroll(staged, Path(signing), ips)
        for path in staged.iterdir():
            path.chmod(0o600)
        if os.path.lexists(pki):
            return load_identities(root)
        staged.rename(pki)
        return load_identities(root)


def _load_ca(context, pki, filename):
    path = pki / filename
    _verify_private(path)
    try:
        context.load_verify_locations(cafile=path)
    except ssl.SSLError as exc:
        raise ValueError(f"Invalid CA certificate {path}: {exc}") from exc
    if context.cert_store_stats() != {"x509": 1, "x509_ca": 1, "crl": 0}:
        raise ValueError(f"{path} must contain exactly one CA certificate")


def _load_leaf(context, pki, basename):
    cert, key = pki / f"{basename}.pem", pki / f"{basename}.key"
    _verify_private(cert)
    _verify_private(key)
    try:
        context.load_cert_chain(cert, key, password="")
    except ssl.SSLError as exc:
        raise ValueError(f"Cannot load certificate {cert} and key {key}: {exc}") from exc


def server_context(root, name, *, require_client=False):
    """Build a TLS listener; OT listeners must pass require_client=True."""
    _verify_server_name(name)
    if not isinstance(require_client, bool):
        raise ValueError("require_client must be a bool")
    pki = _pki_dir(root)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    _load_leaf(context, pki, f"server-{name}")
    if require_client:
        _load_ca(context, pki, "ot-client-ca.pem")
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        context.verify_mode = ssl.CERT_REQUIRED
    return context


def client_context(root, name=None):
    """Verify the server IP SAN and trust only the enrolled OT server CA."""
    if name is not None and (not isinstance(name, str) or name not in _WORKLOADS):
        raise ValueError(f"Unknown lab workload: {name!r}")
    pki = _pki_dir(root)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.hostname_checks_common_name = False
    _load_ca(context, pki, "ot-server-ca.pem")
    if name is not None:
        _load_leaf(context, pki, f"client-{name}")
    return context


def load_identities(root):
    """Load the allowed fingerprint-to-workload map, including an empty map."""
    path = _pki_dir(root) / "identities.json"
    _verify_private(path)

    def unique_object(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate fingerprint")
        return data

    try:
        identities = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except ValueError as exc:
        raise ValueError(f"Invalid identity registry {path}: {exc}") from exc
    if not isinstance(identities, dict):
        raise ValueError(f"{path} must contain a JSON object mapping fingerprints to workloads")
    seen = set()
    for fingerprint, name in identities.items():
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise ValueError(f"{path} contains an invalid SHA-256 fingerprint: {fingerprint!r}")
        if not isinstance(name, str) or name not in _WORKLOADS or name in seen:
            raise ValueError(f"{path} contains an unknown or duplicate workload: {name!r}")
        seen.add(name)
    return identities


def check_cert_expiry(root, warn_days=7):
    """Warn if any leaf certificate expires within warn_days."""
    import ssl as _ssl
    from datetime import datetime, timezone

    pki = _pki_dir(root)
    expired = []
    soon = []
    import subprocess
    for path in sorted(pki.glob("client-*.pem")) + sorted(pki.glob("server-*.pem")):
        try:
            result = subprocess.run(
                ["openssl", "x509", "-in", str(path), "-noout", "-enddate"],
                capture_output=True, text=True, check=True,
            )
            enddate = result.stdout.strip().split("=", 1)[1]
            expiry = datetime.strptime(enddate, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            delta = expiry - datetime.now(timezone.utc)
            if delta.days < 0:
                expired.append((path.name, delta.days))
            elif delta.days <= warn_days:
                soon.append((path.name, delta.days))
        except Exception:
            continue
    if expired:
        print(f"WARNING: Expired certificates: {expired}")
    if soon:
        print(f"WARNING: Certificates expiring within {warn_days} days: {soon}")


def load_revoked(root):
    """Load the set of revoked certificate fingerprints from revoked.json."""
    import json
    path = _pki_dir(root) / "revoked.json"
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return set(data)
        if isinstance(data, dict):
            return set(data.get("revoked", []))
    except Exception:
        pass
    return set()


def revoke_workload(root, fingerprint):
    """Add a certificate fingerprint to the revocation list."""
    import json
    path = _pki_dir(root) / "revoked.json"
    revoked = load_revoked(root)
    revoked.add(fingerprint.lower())
    path.write_text(json.dumps({"revoked": sorted(revoked)}, indent=2) + "\n", encoding="utf-8")
    path.chmod(0o600)
