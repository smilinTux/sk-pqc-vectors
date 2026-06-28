/// Dart consumer of the frozen `sk-pqc` interop KAT vectors.
///
/// Re-derives from the `sk_pqc` Dart package (path dependency on the read-only
/// lib repo) and asserts every golden value in `../vectors/*.json`
/// byte-for-byte. This is the Dart mirror of the reference Python `verify.py`
/// and the Rust verifier.
///
/// What is checked (identical relations across all three impls):
///
/// * **Hybrid KEM** (`hybrid_kem_x25519_mlkem768.json`) — length invariants,
///   the X25519 leg consistency (`X25519(priv[:32]).public == pub[:32]`), and
///   the core interop contract `hybridDecap(ct, priv) == sharedSecret`.
/// * **DM ratchet** (`dm_ratchet_message_keys.json`) — the deterministic KAT
///   `deriveDmMessageKey(epochSecret, epoch, index) == messageKey`.
///
/// Honest caveat (same as the contract README): keygen/encap are randomized, so
/// the frozen, machine-checkable part is the **deterministic decap relation**
/// plus the seed-deterministic X25519 public key — never keygen output. This is
/// hybrid post-quantum crypto (ML-KEM-768 = FIPS 203, X25519 = RFC 7748),
/// secure if EITHER leg holds — not "quantum-proof".
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:sk_pqc/sk_pqc.dart';

/// Tally of a verification pass over one vector file.
class Tally {
  int passed = 0;
  int failed = 0;
  final List<String> failures = [];

  void pass() => passed++;
  void fail(String msg) {
    failed++;
    failures.add(msg);
    stderr.writeln('  FAIL: $msg');
  }
}

Uint8List _hex(String h) {
  final out = Uint8List(h.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(h.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

String toHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

bool _bytesEq(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Locate the repo-root `vectors/` dir by walking up from the current dir.
/// Works whether `dart test`/`dart run` is invoked from `dart/` or the repo
/// root.
Directory findVectorsDir() {
  var dir = Directory.current.absolute;
  for (var i = 0; i < 6; i++) {
    final cand = Directory('${dir.path}/vectors');
    if (File('${cand.path}/dm_ratchet_message_keys.json').existsSync()) {
      return cand;
    }
    final parent = dir.parent;
    if (parent.path == dir.path) break;
    dir = parent;
  }
  throw StateError(
    'could not locate the vectors/ dir from ${Directory.current.path}',
  );
}

Map<String, dynamic> _load(Directory vdir, String name) =>
    jsonDecode(File('${vdir.path}/$name').readAsStringSync())
        as Map<String, dynamic>;

final _x25519 = crypto.X25519();

Future<Uint8List> _x25519PubFromSeed(Uint8List seed) async {
  final kp = await _x25519.newKeyPairFromSeed(seed);
  final pub = await kp.extractPublicKey();
  return Uint8List.fromList(pub.bytes);
}

/// Verify the hybrid KEM decap KATs against the Dart sk_pqc core.
Future<Tally> verifyKem(Directory vdir) async {
  final data = _load(vdir, 'hybrid_kem_x25519_mlkem768.json');
  final lengths = data['lengths'] as Map<String, dynamic>;
  final lpub = lengths['public_key'] as int;
  final lpriv = lengths['private_key'] as int;
  final lct = lengths['ciphertext'] as int;
  final lss = lengths['shared_secret'] as int;
  final lxseed = lengths['x25519_seed'] as int;
  final lxpub = lengths['x25519_pub'] as int;

  // Cross-check the frozen wire lengths against the Dart core's own constants.
  assert(lpub == SkPqcSizes.hybridPublicKey, 'public_key len drift');
  assert(lpriv == SkPqcSizes.hybridPrivateKey, 'private_key len drift');
  assert(lct == SkPqcSizes.hybridCiphertext, 'ciphertext len drift');
  assert(lss == SkPqcSizes.sharedSecret, 'shared_secret len drift');

  final kem = HybridKemImpl();
  final t = Tally();
  for (final cAny in data['cases'] as List) {
    final c = cAny as Map<String, dynamic>;
    final name = c['name'] as String;
    final pub = _hex(c['public_key'] as String);
    final priv = _hex(c['private_key'] as String);
    final ct = _hex(c['ciphertext'] as String);
    final ss = _hex(c['shared_secret'] as String);

    if (pub.length != lpub ||
        priv.length != lpriv ||
        ct.length != lct ||
        ss.length != lss) {
      t.fail('kem[$name]: length invariant violated');
      continue;
    }
    final derivedXPub = await _x25519PubFromSeed(
      Uint8List.sublistView(priv, 0, lxseed),
    );
    if (!_bytesEq(derivedXPub, Uint8List.sublistView(pub, 0, lxpub))) {
      t.fail('kem[$name]: X25519 pub != X25519(seed)');
      continue;
    }
    try {
      final got = await kem.decapsulate(ct, priv);
      if (_bytesEq(got, ss)) {
        t.pass();
      } else {
        t.fail('kem[$name]: decap mismatch: got ${toHex(got)} want ${toHex(ss)}');
      }
    } catch (e) {
      t.fail('kem[$name]: decap error: $e');
    }
  }
  return t;
}

/// Verify the deterministic `deriveDmMessageKey` KATs against the Dart core.
Future<Tally> verifyDm(Directory vdir) async {
  final data = _load(vdir, 'dm_ratchet_message_keys.json');
  final t = Tally();
  for (final cAny in data['cases'] as List) {
    final c = cAny as Map<String, dynamic>;
    final name = c['name'] as String;
    final secret = _hex(c['epoch_secret'] as String);
    final want = _hex(c['message_key'] as String);
    final epoch = c['epoch'] as int;
    final index = c['index'] as int;
    try {
      final got = await deriveDmMessageKey(secret, epoch, index);
      if (_bytesEq(got, want)) {
        t.pass();
      } else {
        t.fail('dm[$name]: got ${toHex(got)} want ${toHex(want)}');
      }
    } catch (e) {
      t.fail('dm[$name]: derive error: $e');
    }
  }
  return t;
}
