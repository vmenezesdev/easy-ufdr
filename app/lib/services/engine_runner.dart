import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../models/models.dart';

class EngineException implements Exception {
  final int exitCode;
  final String code;
  final String message;

  const EngineException({
    required this.exitCode,
    required this.code,
    required this.message,
  });

  bool get isCancelled => exitCode == 4 || code == 'CANCELLED';

  @override
  String toString() => 'EngineException($exitCode, $code): $message';
}

typedef ProcessStarter = Future<Process> Function(
  String executable,
  List<String> arguments,
);

/// Manages execution of the standalone Go CLI binary `ufdr-engine`.
class EngineRunner {
  final String? _overrideBinaryPath;
  final ProcessStarter _startProcess;
  Process? _activeProcess;

  EngineRunner({
    String? binaryPath,
    ProcessStarter? processStarter,
  })  : _overrideBinaryPath = binaryPath,
        _startProcess = processStarter ?? Process.start;

  /// Resolves the path to `ufdr-engine.exe` / `ufdr-engine`:
  /// 1. Explicit constructor override
  /// 2. Env `UFDR_ENGINE_PATH` (dev mode)
  /// 3. `<dir(Platform.resolvedExecutable)>/bin/ufdr-engine.exe` (Windows)
  ///    or `../Helpers/ufdr-engine` (macOS) or `bin/ufdr-engine` (Linux)
  /// 4. Dev fallback relative to repository root (`../engine/ufdr-engine.exe`)
  String resolveBinaryPath() {
    if (_overrideBinaryPath != null && _overrideBinaryPath.trim().isNotEmpty) {
      return _overrideBinaryPath;
    }

    final envPath = Platform.environment['UFDR_ENGINE_PATH'];
    if (envPath != null && envPath.trim().isNotEmpty) {
      return envPath.trim();
    }

    final exeDir = p.dirname(Platform.resolvedExecutable);
    final String bundled;
    if (Platform.isWindows) {
      bundled = p.join(exeDir, 'bin', 'ufdr-engine.exe');
    } else if (Platform.isMacOS) {
      bundled = p.normalize(p.join(exeDir, '..', 'Helpers', 'ufdr-engine'));
    } else {
      bundled = p.join(exeDir, 'bin', 'ufdr-engine');
    }

    if (File(bundled).existsSync()) {
      return bundled;
    }

    // Development fallback when running `flutter run` from app/
    final devName = Platform.isWindows ? 'ufdr-engine.exe' : 'ufdr-engine';
    final devCandidates = [
      p.normalize(p.join(Directory.current.path, '..', 'engine', devName)),
      p.normalize(p.join(Directory.current.path, 'engine', devName)),
    ];
    for (final c in devCandidates) {
      if (File(c).existsSync()) {
        return c;
      }
    }

    return bundled;
  }

  /// Parses an arbitrary byte stream of NDJSON lines, safely handling partial UTF-8
  /// and lines split across chunk boundaries.
  static Stream<ProgressEvent> parseNdjsonStream(Stream<List<int>> byteStream) {
    final controller = StreamController<ProgressEvent>();
    var buffer = '';

    void emitLine(String line) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) return;
      try {
        final decoded = jsonDecode(trimmed);
        if (decoded is Map<String, dynamic>) {
          controller.add(ProgressEvent.fromJson(decoded));
        }
      } catch (_) {
        // Ignore non-JSON stderr noise
      }
    }

    final sub = byteStream.transform(utf8.decoder).listen(
      (chunk) {
        buffer += chunk;
        while (true) {
          final nl = buffer.indexOf('\n');
          if (nl < 0) break;
          final line = buffer.substring(0, nl);
          buffer = buffer.substring(nl + 1);
          emitLine(line);
        }
      },
      onError: controller.addError,
      onDone: () {
        if (buffer.trim().isNotEmpty) {
          emitLine(buffer);
        }
        controller.close();
      },
      cancelOnError: false,
    );

    controller.onCancel = () => sub.cancel();
    return controller.stream;
  }

  /// Maps exit codes 0..4 to clear Portuguese fallback messages when no structured error was emitted.
  static String defaultErrorForExitCode(int exitCode) {
    switch (exitCode) {
      case 1:
        return 'Erro interno de processamento, I/O ou SQLite no motor.';
      case 2:
        return 'Argumentos, data de corte ou fuso horário inválidos.';
      case 3:
        return 'Arquivo ausente, ZIP corrompido ou report.xml ausente/ambíguo.';
      case 4:
        return 'Operação cancelada pelo usuário.';
      default:
        return 'Motor encerrou com código inesperado ($exitCode).';
    }
  }

  Future<EngineVersionInfo> version() async {
    final bin = resolveBinaryPath();
    final proc = await _startProcess(bin, ['version']);
    final stdoutText = await proc.stdout.transform(utf8.decoder).join();
    final stderrText = await proc.stderr.transform(utf8.decoder).join();
    final exitCode = await proc.exitCode;
    if (exitCode != 0) {
      throw EngineException(
        exitCode: exitCode,
        code: 'VERSION_FAILED',
        message: stderrText.trim().isEmpty
            ? defaultErrorForExitCode(exitCode)
            : stderrText.trim(),
      );
    }
    final decoded = jsonDecode(stdoutText.trim()) as Map<String, dynamic>;
    return EngineVersionInfo.fromJson(decoded);
  }

  Future<InspectResult> inspect(List<String> inputPaths) async {
    final bin = resolveBinaryPath();
    final args = <String>['inspect'];
    for (final path in inputPaths) {
      args.addAll(['--input', path]);
    }
    final proc = await _startProcess(bin, args);
    final stdoutFuture = proc.stdout.transform(utf8.decoder).join();
    final stderrEvents = <ProgressEvent>[];
    final stderrFuture = parseNdjsonStream(proc.stderr).forEach(stderrEvents.add);
    final exitCode = await proc.exitCode;
    final stdoutText = await stdoutFuture;
    await stderrFuture;

    if (exitCode != 0) {
      final errEv = stderrEvents.where((e) => e.isError).lastOrNull;
      throw EngineException(
        exitCode: exitCode,
        code: errEv?.code ?? 'INSPECT_ERROR',
        message: errEv?.message ?? defaultErrorForExitCode(exitCode),
      );
    }

    final decoded = jsonDecode(stdoutText.trim()) as Map<String, dynamic>;
    return InspectResult.fromJson(decoded);
  }

  /// Runs `ufdr-engine analyze` streaming real-time NDJSON ProgressEvents.
  Future<String> analyze(
    AnalyzeRequest req, {
    void Function(ProgressEvent event)? onProgress,
  }) async {
    final bin = resolveBinaryPath();
    final args = <String>['analyze'];
    for (final path in req.inputPaths) {
      args.addAll(['--input', path]);
    }
    for (final seg in req.entryPath) {
      args.addAll(['--entry', seg]);
    }
    args.addAll(['--cutoff', req.cutoff]);
    args.addAll(['--tz', req.timezone]);
    if (req.allTimestamps) {
      args.add('--all-timestamps');
    }
    if (req.checksumPath != null && req.checksumPath!.trim().isNotEmpty) {
      args.addAll(['--checksum', req.checksumPath!.trim()]);
    }
    if (req.clientName.trim().isNotEmpty) {
      args.addAll(['--client', req.clientName.trim()]);
    }
    if (req.caseLabel.trim().isNotEmpty) {
      args.addAll(['--case', req.caseLabel.trim()]);
    }
    args.addAll(['--out', req.outPath]);

    return _runStreamingCommand(bin, args, onProgress: onProgress, fallbackOut: req.outPath);
  }

  /// Runs `ufdr-engine export` for html, json, or zip.
  Future<String> exportReport({
    required String dbPath,
    required String format,
    required String outPath,
    int htmlMaxRows = 500,
    void Function(ProgressEvent event)? onProgress,
  }) async {
    final bin = resolveBinaryPath();
    final args = <String>[
      'export',
      '--db',
      dbPath,
      '--format',
      format,
      '--html-max-rows',
      htmlMaxRows.toString(),
      '--out',
      outPath,
    ];
    return _runStreamingCommand(bin, args, onProgress: onProgress, fallbackOut: outPath);
  }

  Future<String> _runStreamingCommand(
    String bin,
    List<String> args, {
    void Function(ProgressEvent event)? onProgress,
    required String fallbackOut,
  }) async {
    final proc = await _startProcess(bin, args);
    _activeProcess = proc;

    ProgressEvent? lastError;
    String? donePath;

    // Drain stdout so subprocess never blocks on stdout pipe
    final stdoutDrain = proc.stdout.drain<void>();
    final stderrDone = parseNdjsonStream(proc.stderr).forEach((ev) {
      if (ev.isError) {
        lastError = ev;
      }
      if (ev.isDone && ev.dbPath != null && ev.dbPath!.isNotEmpty) {
        donePath = ev.dbPath;
      }
      onProgress?.call(ev);
    });

    final exitCode = await proc.exitCode;
    await Future.wait([stdoutDrain, stderrDone]);

    if (identical(_activeProcess, proc)) {
      _activeProcess = null;
    }

    if (exitCode != 0) {
      throw EngineException(
        exitCode: exitCode,
        code: lastError?.code ?? (exitCode == 4 ? 'CANCELLED' : 'ENGINE_ERROR'),
        message: lastError?.message ?? defaultErrorForExitCode(exitCode),
      );
    }

    return donePath ?? fallbackOut;
  }

  /// Cancels the currently running subprocess (SIGTERM / kill).
  bool cancelActive() {
    final proc = _activeProcess;
    if (proc == null) return false;
    // Try graceful SIGTERM first; on Windows ProcessSignal.sigterm terminates cleanly
    return proc.kill();
  }
}
