"""Exercise the fixture sender and receiver over real loopback mTLS."""

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
ROUTE = "/agent/v1/events:batch"


def certificates(folder, agent_id, *, client_lifetime=None):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SentinelX transient fixture root")])

    def builder(name, issuer, key, through=None):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(through or now + timedelta(hours=1)))

    ca = (builder(subject, subject, ca_key)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    root = folder / "root.pem"
    root.write_bytes(ca.public_bytes(serialization.Encoding.PEM))

    def leaf(label, san, purpose, through=None):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        cert = (builder(name, subject, key, through)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([purpose]), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        cert_file, key_file = folder / f"{label}.pem", folder / f"{label}.key"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return str(cert_file), str(key_file), cert.fingerprint(hashes.SHA256()).hex()

    server = leaf("server", x509.IPAddress(ipaddress.ip_address("127.0.0.1")), ExtendedKeyUsageOID.SERVER_AUTH)
    wrong_name = leaf("wrong-name", x509.DNSName("fixture.invalid"), ExtendedKeyUsageOID.SERVER_AUTH)
    agent = leaf("agent", x509.UniformResourceIdentifier(f"urn:sentinelx:agent:{agent_id}"),
                 ExtendedKeyUsageOID.CLIENT_AUTH, now + client_lifetime if client_lifetime else None)
    unregistered = leaf("unregistered", x509.UniformResourceIdentifier(f"urn:sentinelx:agent:{agent_id}"),
                       ExtendedKeyUsageOID.CLIENT_AUTH)
    wrong_san = leaf("wrong-san", x509.UniformResourceIdentifier("urn:sentinelx:agent:another-fixture"),
                    ExtendedKeyUsageOID.CLIENT_AUTH)
    return str(root), server, wrong_name, agent, unregistered, wrong_san


@contextmanager
def receiver(args, folder, config, *, lab_timings=False, arguments=()):
    path = folder / "receiver.json"
    log = folder / "receiver.log"
    path.write_text(json.dumps(config), encoding="utf-8")
    environment = dict(os.environ)
    environment["Kestrel__Endpoints__Unapproved__Url"] = "http://127.0.0.1:0"
    if lab_timings:
        environment["SENTINELX_LAB_TIMINGS"] = "1"
    with log.open("wb") as output:
        server = subprocess.Popen([*args, str(path), *map(str, arguments)], stdout=output, stderr=subprocess.STDOUT, env=environment)
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and server.poll() is None:
            if (text := log.read_text(encoding="utf-8", errors="replace")).startswith("https://127.0.0.1:") and "\n" in text:
                break
            time.sleep(0.05)
        else:
            raise AssertionError(f"receiver startup failed: {log.read_text(errors='replace')}")
        yield text.splitlines()[0] + "/"
    finally:
        if server.poll() is None:
            server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


def request(endpoint, root, identity, batch, *, sample=None):
    return request_payload(endpoint, root, identity, ROUTE, "application/x-ndjson", b"\n".join(batch) + b"\n", sample=sample)


def request_payload(endpoint, root, identity, route, media_type, body, *, sample=None):
    context = client_tls(root, identity)
    address = urlsplit(endpoint)
    with closing(http.client.HTTPSConnection(address.hostname, address.port, context=context, timeout=5)) as conn:
        return submit_payload(conn, route, media_type, body, sample=sample)


def client_tls(root, identity):
    context = ssl.create_default_context(cafile=root)
    if identity:
        context.load_cert_chain(*identity[:2])
    return context


def submit_payload(conn, route, media_type, body, *, sample=None, retry_headers=None):
    try:
        if sample is not None:
            began = time.perf_counter()
            sample["tcp_tls_connect"] = 0.0
            if conn.sock is None:
                conn.connect()
                sample["tcp_tls_connect"] = (time.perf_counter() - began) * 1000
            began = time.perf_counter()
        conn.request("POST", route, body, {"Content-Type": media_type})
        with conn.getresponse() as result:
            payload = result.read()
            if retry_headers is not None:
                retry_headers["retry_after"] = result.getheader("Retry-After", "")
                retry_headers["backpressure"] = result.getheader("X-SentinelX-Backpressure", "")
                retry_headers["commit_through"] = result.getheader("X-SentinelX-Commit-Through", "")
                retry_headers["next_sequence"] = result.getheader("X-SentinelX-Next-Sequence", "")
                retry_headers["lab_failure"] = result.getheader("X-SentinelX-Lab-Failure", "")
            if sample is not None:
                sample["http_request"] = (time.perf_counter() - began) * 1000
                for field in result.getheader("Server-Timing", "").split(","):
                    metric, sep, value = field.strip().partition(";dur=")
                    if sep:
                        sample[metric] = float(value)
            return result.status, payload
    except (ssl.SSLError, ConnectionError, http.client.RemoteDisconnected) as error:
        conn.close()
        return None, str(error).encode()


@contextmanager
def invalid_receipt_server(root, server_id, receipts):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"receipts": receipts}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(*server_id[:2])
        tls.load_verify_locations(cafile=root)
        tls.verify_mode = ssl.CERT_REQUIRED
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/"
        finally:
            server.shutdown()
            worker.join(timeout=5)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("agent", type=Path)
    parser.add_argument("receiver", type=Path)
    flags = parser.parse_args()
    dotnet = str(flags.dotnet.resolve(strict=True))
    agent = str(flags.agent.resolve(strict=True))
    receive = [dotnet, str(flags.receiver.resolve(strict=True))]

    def run(*arguments, accepted=True):
        result = subprocess.run([dotnet, agent, *map(str, arguments)], capture_output=True, timeout=20)
        if (result.returncode == 0) != accepted:
            raise AssertionError(f"{arguments[0]} returned {result.returncode}: {result.stderr!r}")
        return result.stdout

    with TemporaryDirectory(prefix="sx-mtls-") as tmp:
        folder = Path(tmp)
        spool, store = folder / "spool.db", folder / "receiver.db"
        state = json.loads(run("init", spool))
        run("replay", spool, ROOT / "lab/fixtures/windows-observe.jsonl")
        events = run("peek", spool).splitlines()
        assert len(events) == 4
        root, server_id, wrong_name, client, unregistered, wrong_san = certificates(folder, state["agent_id"])
        settings = {
            "database": str(store), "rootCertificate": root, "serverCertificate": server_id[0], "serverKey": server_id[1],
            "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
            "streamId": state["stream_id"], "genesisHead": state["genesis_head"],
        }

        def send(endpoint, accepted=True):
            return run("send-lab", spool, endpoint, root, *client[:2], accepted=accepted)

        def saved():
            with closing(sqlite3.connect(store)) as db:
                return [row[0] for row in db.execute("SELECT body FROM received ORDER BY seq")]

        with receiver(receive, folder, dict(settings, serverCertificate=wrong_name[0], serverKey=wrong_name[1])) as endpoint:
            send(endpoint, accepted=False)
            assert saved() == []
        with receiver(receive, folder, dict(settings, clientFingerprint=wrong_san[2])) as endpoint:
            assert request(endpoint, root, wrong_san, events)[0] is None
            assert saved() == []

        confirmations = [{"event_id": json.loads(line)["event_id"], "sha256": sha256(line).hexdigest(),
                          "status": "committed"} for line in events]
        legacy = [dict(item, status="accepted-durable") for item in confirmations]
        with invalid_receipt_server(root, server_id, legacy) as endpoint:
            send(endpoint, accepted=False)
            assert run("peek", spool).splitlines() == events
        broker_only = [dict(item, status="broker-accepted") for item in confirmations]
        with invalid_receipt_server(root, server_id, broker_only) as endpoint:
            run("send-lab", spool, endpoint, root, *client[:2], "--commits-only", accepted=False)
            assert run("peek", spool).splitlines() == events
        with invalid_receipt_server(root, server_id, confirmations[:-1]) as endpoint:
            send(endpoint, accepted=False)
        with invalid_receipt_server(root, server_id, [*confirmations[:-1], dict(confirmations[-1], sha256="0" * 64)]) as endpoint:
            send(endpoint, accepted=False)
        assert run("peek", spool).splitlines() == events
        print("client_validation=wrong_hostname_and_incomplete_or_wrong_digest_receipts_preserved_queue")

        with receiver(receive, folder, settings) as endpoint:
            assert request(endpoint, root, None, events)[0] is None
            assert request(endpoint, root, unregistered, events)[0] is None
            substitute = json.loads(events[0])
            substitute["workspace_id"] = substitute["boot_id"]
            result = request(endpoint, root, client, [canonical(substitute)])
            assert result[0] == 403, result
            nonfixture = json.loads(events[0])
            nonfixture["data_class"] = "vm-observed"
            assert request(endpoint, root, client, [canonical(nonfixture)])[0] == 400
            assert request(endpoint, root, client, [events[0], events[2]])[0] == 409
            assert request(endpoint, root, client, [events[0] + b" "])[0] == 400
            assert saved() == []
            status, body = request(endpoint, root, client, events[:2])
            assert status == 200, (status, body)
            assert json.loads(body)["receipts"] == confirmations[:2]
            assert saved() == events[:2]
            keys = [{k: item[k] for k in ("event_id", "sha256")} for item in confirmations]
            commit_body = json.dumps({"events": keys}).encode()
            status, body = request_payload(endpoint, root, client, "/agent/v1/events:commits", "application/json", commit_body)
            assert status == 200
            assert [item["status"] for item in json.loads(body)["receipts"]] == [
                "committed-duplicate", "committed-duplicate", "not-committed", "not-committed",
            ]
        # The receiver persisted the first two events, but the actual sender never received the ACK.
        send(endpoint, accepted=False)
        assert run("peek", spool).splitlines() == events
        print("receiver_validation=missing_or_unregistered_cert_wrong_san_scope_gap_and_noncanonical_input_rejected")

        with receiver(receive, folder, settings) as endpoint:
            assert saved() == events[:2]
            assert json.loads(send(endpoint)) == {"submitted": 4, "confirmed": 4, "duplicate": 2}
            assert saved() == events
            assert run("peek", spool) == b""
            assert json.loads(send(endpoint)) == {"submitted": 0, "confirmed": 0, "duplicate": 0}

            changed = json.loads(events[0])
            changed["process"]["pid"] += 1
            previous = changed.pop("previous_hash")
            changed.pop("record_hash")
            content_hash = sha256(canonical(changed)).digest()
            changed["previous_hash"] = previous
            changed["record_hash"] = sha256(b"SX/RECORD/v1\0" + bytes.fromhex(previous) + content_hash).hexdigest()
            assert request(endpoint, root, client, [canonical(changed)])[0] == 409
            assert saved() == events
        print("restart_replay=4 unique stored / 2 duplicate receipts / 0 pending; changed duplicate rejected")

        revocation = folder / "revoked.db"
        scoped = dict(settings, revocationDatabase=str(revocation))
        config_file = folder / "receiver.json"
        config_file.write_text(json.dumps(scoped), encoding="utf-8")
        subprocess.run([*receive, "revocations-init", str(config_file)], check=True,
                       capture_output=True, timeout=10)
        with closing(sqlite3.connect(revocation)) as ledger, ledger:
            ledger.executescript("DROP TABLE agent_certs; ALTER TABLE identity DROP COLUMN initial_fingerprint; PRAGMA user_version=1;")
        renewed = json.loads(events[-1])
        renewed["agent_seq"] = "5"
        renewed["event_id"] = renewed["event_id"].rsplit("/", 1)[0] + "/5"
        renewed["source"]["record_id"] = "5"
        previous = renewed.pop("record_hash")
        renewed.pop("previous_hash")
        content_hash = sha256(canonical(renewed)).digest()
        renewed.update(previous_hash=previous,
                       record_hash=sha256(b"SX/RECORD/v1\0" + bytes.fromhex(previous) + content_hash).hexdigest())
        fifth = canonical(renewed)
        with receiver(receive, folder, scoped) as endpoint:
            assert request(endpoint, root, unregistered, [fifth])[0] is None
            address = urlsplit(endpoint)
            tls = ssl.create_default_context(cafile=root)
            tls.load_cert_chain(*client[:2])
            with closing(http.client.HTTPSConnection(address.hostname, address.port, context=tls, timeout=5)) as keepalive:
                def submit(route=ROUTE, data=events[0] + b"\n", media_type="application/x-ndjson"):
                    keepalive.request("POST", route, data, {"Content-Type": media_type})
                    with keepalive.getresponse() as response:
                        response.read()
                        return response.status

                assert submit() == 200
                assert submit("/agent/v1/events:commits", commit_body, "application/json") == 200
                socket = keepalive.sock
                assert socket is not None
                stage = [*receive, "stage-lab-renewal", str(config_file)]
                assert subprocess.run([*stage, unregistered[0], "61"], capture_output=True, timeout=10).returncode != 0
                assert subprocess.run([*stage, wrong_san[0], "10"], capture_output=True, timeout=10).returncode != 0
                result = json.loads(subprocess.run([*stage, unregistered[0], "10"], check=True,
                                                   capture_output=True, timeout=10).stdout)
                assert result["fingerprint"] == unregistered[2] and result["status"] == "staged"
                assert subprocess.run([*stage, unregistered[0], "10"], capture_output=True, timeout=10).returncode != 0
                assert request(endpoint, root, unregistered, [fifth])[0] == 200
                assert saved() == [*events, fifth] and submit() == 200 and keepalive.sock is socket
                with closing(sqlite3.connect(revocation)) as ledger, ledger:
                    ledger.execute("UPDATE agent_certs SET overlap_until=? WHERE fingerprint=?",
                                   ("2000-01-01T00:00:00.0000000Z", client[2]))
                assert submit() == 403 and request(endpoint, root, client, events)[0] is None
                with closing(sqlite3.connect(revocation)) as ledger, ledger:
                    ledger.execute("UPDATE agent_certs SET overlap_until=? WHERE fingerprint=?",
                                   (result["overlap_through_utc"], client[2]))
                assert submit() == 200
                revoke = [*receive, "revoke-lab", str(config_file)]
                subprocess.run([*revoke, client[2]], check=True, capture_output=True, timeout=10)
                subprocess.run(revoke, check=True, capture_output=True, timeout=10)
                assert submit() == 403 and keepalive.sock is socket
                assert submit("/agent/v1/events:commits", commit_body, "application/json") == 403
                assert keepalive.sock is socket
            assert request(endpoint, root, client, events)[0] is None
            assert request(endpoint, root, unregistered, [fifth])[0] == 200
        with receiver(receive, folder, scoped) as endpoint:
            assert request(endpoint, root, client, events)[0] is None
            assert request(endpoint, root, unregistered, [fifth])[0] == 200
        assert subprocess.run([*receive, "revocations-init", str(config_file)],
                              capture_output=True, timeout=10).returncode != 0
        print("revocation=existing_tls_connection_and_new_handshakes_denied_revocation_retained_after_restart")
        print("mtls_renewal=legacy_ledger_live_upgrade_authorized_overlap_expiry_revocation_and_contiguous_stream")

        short = folder / "expiring"
        short.mkdir()
        short_root, short_server, _, short_client, _, _ = certificates(
            short, state["agent_id"], client_lifetime=timedelta(seconds=9))
        short_settings = dict(settings, database=str(short / "receiver.db"), rootCertificate=short_root,
                              serverCertificate=short_server[0], serverKey=short_server[1],
                              clientFingerprint=short_client[2])
        unicode_event = json.loads(events[0])
        unicode_event["process"]["image_basename"] = 'SentinelX-\uD55C\uAE00".exe'
        previous = unicode_event.pop("previous_hash")
        unicode_event.pop("record_hash")

        def canonical_unicode(value):
            return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        content = sha256(canonical_unicode(unicode_event)).digest()
        unicode_event.update(previous_hash=previous,
                             record_hash=sha256(b"SX/RECORD/v1\0" + bytes.fromhex(previous) + content).hexdigest())
        original = canonical_unicode(unicode_event) + b"\n"
        deadline = x509.load_pem_x509_certificate(Path(short_client[0]).read_bytes()).not_valid_after_utc.timestamp()
        with receiver(receive, short, short_settings) as endpoint:
            address = urlsplit(endpoint)
            with closing(http.client.HTTPSConnection(address.hostname, address.port,
                                                      context=client_tls(short_root, short_client), timeout=5)) as conn:
                def submit_short(body):
                    return submit_payload(conn, ROUTE, "application/x-ndjson", body)[0]

                assert submit_short(canonical_unicode(dict(unicode_event, record_hash="0" * 64)) + b"\n") == 400
                assert submit_short(canonical(unicode_event) + b"\n") == 400
                assert submit_short(original) == 200
                socket = conn.sock
                time.sleep(max(0, deadline - time.time() - 0.65))
                assert submit_short(original) == 200
                time.sleep(max(0, deadline - time.time() + 0.25))
                assert submit_short(original) == 403 and conn.sock is socket
        print("pinned_mtls=unicode_canonical_record_verified_noncanonical_and_bad_hash_rejected_cached_chain_expires")


if __name__ == "__main__":
    main()
