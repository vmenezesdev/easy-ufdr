import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:ufdr_app/models/models.dart';
import 'package:ufdr_app/services/engine_runner.dart';

class _FakeProcess implements Process {
  final StreamController<List<int>> _stdoutCtrl = StreamController<List<int>>();
  final StreamController<List<int>> _stderrCtrl = StreamController<List<int>>();
  final Completer<int> _exitCompleter = Completer<int>();
  bool killed = false;

  @override
  Stream<List<int>> get stdout => _stdoutCtrl.stream;

  @override
  Stream<List<int>> get stderr => _stderrCtrl.stream;

  @override
  Future<int> get exitCode => _exitCompleter.future;

  @override
  IOSink get stdin => throw UnimplementedError();

  @override
  int get pid => 12345;

  void emitStderr(List<int> bytes) => _stderrCtrl.add(bytes);
  void emitStdout(String text) => _stdoutCtrl.add(utf8.encode(text));

  void finish(int code) {
    if (!_stdoutCtrl.isClosed) _stdoutCtrl.close();
    if (!_stderrCtrl.isClosed) _stderrCtrl.close();
    if (!_exitCompleter.isCompleted) _exitCompleter.complete(code);
  }

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    killed = true;
    emitStderr(utf8.encode('{"stage":"error","code":"CANCELLED","message":"Cancelado"}\n'));
    finish(4);
    return true;
  }
}

void main() {
  group('EngineRunner NDJSON chunked parsing', () {
    test('handles partial chunks, split UTF-8 bytes, multiple lines, and noise', () async {
      final ctrl = StreamController<List<int>>();
      final eventsFuture = EngineRunner.parseNdjsonStream(ctrl.stream).toList();

      final line1 = utf8.encode(
        '{"stage":"open","pct":0,"message":"Abrindo extração çãó..."}\n',
      );
      final line2 = utf8.encode(
        '{"stage":"parse","pct":45,"bytes_read":1024,"bytes_total":2048,"files_seen":10,"files_kept":5,"models_seen":20,"models_kept":8,"elapsed_ms":500}\n',
      );
      final noise = utf8.encode('non-json stderr warning line\n');
      final line3 = utf8.encode(
        '{"stage":"done","pct":100,"db_path":"C:\\\\tmp\\\\case.ufdr.db"}', // no trailing newline
      );

      // Split line1 right in the middle of a multi-byte UTF-8 char and JSON token
      ctrl.add(line1.sublist(0, 15));
      ctrl.add(line1.sublist(15, line1.length - 6));
      ctrl.add([...line1.sublist(line1.length - 6), ...line2.sublist(0, 12)]);
      ctrl.add([...line2.sublist(12), ...noise, ...line3]);
      await ctrl.close();

      final events = await eventsFuture;
      expect(events.length, 3);
      expect(events[0].stage, 'open');
      expect(events[0].message, 'Abrindo extração çãó...');
      expect(events[1].stage, 'parse');
      expect(events[1].pct, 45);
      expect(events[1].filesKept, 5);
      expect(events[1].modelsKept, 8);
      expect(events[2].isDone, isTrue);
      expect(events[2].dbPath, r'C:\tmp\case.ufdr.db');
    });
  });

  group('EngineRunner exit codes 0..4 and cancellation', () {
    for (final code in [1, 2, 3, 4]) {
      test('maps exit code $code to EngineException', () async {
        final fake = _FakeProcess();
        final runner = EngineRunner(
          binaryPath: 'fake-engine',
          processStarter: (exe, args) async {
            scheduleMicrotask(() {
              fake.emitStderr(utf8.encode(
                '{"stage":"error","code":"ERR_$code","message":"Erro $code"}\n',
              ));
              fake.finish(code);
            });
            return fake;
          },
        );

        await expectLater(
          () => runner.analyze(const AnalyzeRequest(
            inputPaths: ['in.ufdr'],
            cutoff: '2025-06-01T00:00',
            outPath: 'out.ufdr.db',
          )),
          throwsA(
            isA<EngineException>()
                .having((e) => e.exitCode, 'exitCode', code)
                .having((e) => e.isCancelled, 'isCancelled', code == 4),
          ),
        );
      });
    }

    test('cancelActive kills running subprocess and yields cancelled exception', () async {
      final fake = _FakeProcess();
      final started = Completer<void>();
      final runner = EngineRunner(
        binaryPath: 'fake-engine',
        processStarter: (exe, args) async {
          started.complete();
          return fake;
        },
      );

      final fut = runner.analyze(const AnalyzeRequest(
        inputPaths: ['in.ufdr'],
        cutoff: '2025-06-01T00:00',
        outPath: 'out.ufdr.db',
      ));

      await started.future;
      await Future<void>.delayed(Duration.zero);
      expect(runner.cancelActive(), isTrue);
      expect(fake.killed, isTrue);

      await expectLater(
        fut,
        throwsA(isA<EngineException>().having((e) => e.isCancelled, 'isCancelled', true)),
      );
    });

    test('real ufdr-engine.exe version succeeds with exit code 0', () async {
      final engineExe = p.normalize(
        p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
      );
      if (!File(engineExe).existsSync()) {
        markTestSkipped('ufdr-engine.exe not built yet');
        return;
      }
      final runner = EngineRunner(binaryPath: engineExe);
      final ver = await runner.version();
      expect(ver.engine, 'ufdr-engine');
      expect(ver.version, '2.0.0');
      expect(ver.schemaVersion, 2);
    });
  });
}
