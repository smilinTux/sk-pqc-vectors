/// Integration test: the Dart sk_pqc core MUST satisfy every frozen vector.
///
/// `dart test` is the machine-checked side of the interop contract. These
/// assert zero failures AND the exact expected case counts, so a truncated or
/// silently-empty vector file fails loudly instead of trivially passing.
///
/// The KEM half needs liboqs (native ML-KEM-768 over FFI). If liboqs cannot be
/// loaded the KEM group fails with a clear error rather than a silent skip —
/// install liboqs (>=0.10) or set SK_PQC_LIBOQS to its path.
@TestOn('vm')
library;

import 'package:sk_pqc_vectors_verify/verify.dart';
import 'package:test/test.dart';

void main() {
  final vdir = findVectorsDir();

  test('KEM decap vectors match the Dart sk_pqc core', () async {
    final t = await verifyKem(vdir);
    expect(t.failed, 0, reason: t.failures.join('\n'));
    expect(t.passed, greaterThanOrEqualTo(5));
  });

  test('DM ratchet vectors match the Dart sk_pqc core', () async {
    final t = await verifyDm(vdir);
    expect(t.failed, 0, reason: t.failures.join('\n'));
    expect(t.passed, 60);
  });
}
