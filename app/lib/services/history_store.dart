import 'dart:io';

import 'package:intl/intl.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqlite3/sqlite3.dart';

import '../models/models.dart';

/// Manages the local folder of portable `.ufdr.db` cases (`%LOCALAPPDATA%\UFDRAnalyzer\cases\`).
class HistoryStore {
  final Directory? _overrideCasesDir;

  HistoryStore({Directory? casesDir}) : _overrideCasesDir = casesDir;

  Future<Directory> getCasesDirectory() async {
    if (_overrideCasesDir != null) {
      if (!await _overrideCasesDir.exists()) {
        await _overrideCasesDir.create(recursive: true);
      }
      return _overrideCasesDir;
    }

    Directory baseDir;
    if (Platform.isWindows) {
      final localAppData = Platform.environment['LOCALAPPDATA'];
      if (localAppData != null && localAppData.isNotEmpty) {
        baseDir = Directory(p.join(localAppData, 'UFDRAnalyzer', 'cases'));
      } else {
        final support = await getApplicationSupportDirectory();
        baseDir = Directory(p.join(support.path, 'cases'));
      }
    } else {
      final support = await getApplicationSupportDirectory();
      baseDir = Directory(p.join(support.path, 'UFDRAnalyzer', 'cases'));
    }

    if (!await baseDir.exists()) {
      await baseDir.create(recursive: true);
    }
    return baseDir;
  }

  /// Generates `<casesDir>/<timestamp>_<slug>.ufdr.db`.
  Future<String> generateCaseDbPath(String caseLabel, String fallbackName) async {
    final dir = await getCasesDirectory();
    final ts = DateFormat('yyyyMMdd_HHmmss').format(DateTime.now());
    final raw = caseLabel.trim().isNotEmpty ? caseLabel.trim() : fallbackName.trim();
    var slug = raw
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '_')
        .replaceAll(RegExp(r'^_+|_+$'), '');
    if (slug.isEmpty) slug = 'caso';
    if (slug.length > 48) slug = slug.substring(0, 48);
    return p.join(dir.path, '${ts}_$slug.ufdr.db');
  }

  /// Lists all `.ufdr.db` files in the cases directory, reading only `case_meta` (instant).
  Future<List<HistoryEntry>> listCases() async {
    final dir = await getCasesDirectory();
    if (!await dir.exists()) return const [];

    final entries = <HistoryEntry>[];
    await for (final entity in dir.list()) {
      if (entity is! File) continue;
      if (!entity.path.toLowerCase().endsWith('.ufdr.db')) continue;
      final stat = await entity.stat();
      final meta = _readMetaFast(entity.path);
      if (meta == null) continue;
      entries.add(HistoryEntry(
        dbPath: entity.path,
        fileSizeBytes: stat.size,
        modifiedAt: stat.modified,
        meta: meta,
      ));
    }

    entries.sort((a, b) => b.modifiedAt.compareTo(a.modifiedAt));
    return entries;
  }

  CaseMeta? _readMetaFast(String dbPath) {
    Database? db;
    try {
      db = sqlite3.open(dbPath, mode: OpenMode.readOnly);
      final map = <String, String>{};
      for (final row in db.select('SELECT key, value FROM case_meta')) {
        map[row['key'].toString()] = row['value'].toString();
      }
      return CaseMeta(map);
    } catch (_) {
      return null;
    } finally {
      db?.dispose();
    }
  }

  Future<void> deleteCase(String dbPath) async {
    final file = File(dbPath);
    if (await file.exists()) {
      await file.delete();
    }
  }

  Future<void> clearHistory() async {
    final dir = await getCasesDirectory();
    if (!await dir.exists()) return;
    await for (final entity in dir.list()) {
      if (entity is File && entity.path.toLowerCase().endsWith('.ufdr.db')) {
        try {
          await entity.delete();
        } catch (_) {}
      }
    }
  }

  Future<void> openCasesFolderInExplorer() async {
    final dir = await getCasesDirectory();
    if (Platform.isWindows) {
      await Process.run('explorer.exe', [dir.path]);
    } else if (Platform.isMacOS) {
      await Process.run('open', [dir.path]);
    } else {
      await Process.run('xdg-open', [dir.path]);
    }
  }
}
