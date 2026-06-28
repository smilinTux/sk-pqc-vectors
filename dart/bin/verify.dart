/// Human-runnable Dart verifier for the frozen sk-pqc interop vectors.
///
/// `dart run sk_pqc_vectors_verify:verify` (or `dart test`) re-derives from the
/// sk_pqc Dart core and asserts every golden vector. Exit code is 0 iff all
/// match. The native ML-KEM-768 path needs liboqs (set SK_PQC_LIBOQS to its
/// path if it is not on the default loader search path).
import 'dart:io';

import 'package:sk_pqc_vectors_verify/verify.dart';

Future<void> main() async {
  final vdir = findVectorsDir();
  stdout.writeln('sk-pqc Dart core: liboqs (ML-KEM-768, FFI) + X25519');
  stdout.writeln('KEM (hybrid x25519-mlkem768, decap contract):');
  final kem = await verifyKem(vdir);
  stdout.writeln('  ${kem.passed} passed, ${kem.failed} failed');
  stdout.writeln('DM ratchet (deriveDmMessageKey KAT):');
  final dm = await verifyDm(vdir);
  stdout.writeln('  ${dm.passed} passed, ${dm.failed} failed');

  final totalFail = kem.failed + dm.failed;
  if (totalFail > 0) {
    stderr.writeln(
      '\nFAILED: $totalFail vector(s) did not match the Dart sk_pqc core.',
    );
    exit(1);
  }
  stdout.writeln(
    '\nOK: all ${kem.passed + dm.passed} vectors match the Dart sk_pqc core.',
  );
}
