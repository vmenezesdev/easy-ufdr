import 'dart:async';
import 'dart:convert';
import 'dart:isolate';

import 'package:sqlite3/sqlite3.dart';

import '../models/models.dart';

/// Persistent background Isolate client for read-only SQLite + FTS5 queries on `.ufdr.db`.
/// Keeps the Flutter UI thread at 60 fps with O(1) RAM even on multi-million-row cases.
class CaseDbClient {
  final String dbPath;
  Isolate? _isolate;
  SendPort? _workerPort;
  ReceivePort? _responsePort;
  StreamSubscription<dynamic>? _responseSub;
  int _nextReqId = 1;
  final Map<int, Completer<dynamic>> _pending = {};
  bool _closed = false;

  CaseDbClient._(this.dbPath);

  static Future<CaseDbClient> open(String dbPath) async {
    final client = CaseDbClient._(dbPath);
    await client._start();
    return client;
  }

  Future<void> _start() async {
    final readyPort = ReceivePort();
    _responsePort = ReceivePort();

    _isolate = await Isolate.spawn(
      _dbWorkerEntry,
      [readyPort.sendPort, _responsePort!.sendPort, dbPath],
      debugName: 'CaseDbIsolate',
    );

    final initResult = await readyPort.first;
    readyPort.close();

    if (initResult is Map && initResult['error'] != null) {
      await close();
      throw StateError('Falha ao abrir caso (.ufdr.db): ${initResult['error']}');
    }

    _workerPort = initResult as SendPort;
    _responseSub = _responsePort!.listen((message) {
      if (message is Map) {
        final id = message['id'] as int?;
        if (id == null) return;
        final completer = _pending.remove(id);
        if (completer == null) return;
        if (message['error'] != null) {
          completer.completeError(StateError(message['error'].toString()));
        } else {
          completer.complete(message['result']);
        }
      }
    });
  }

  Future<T> _call<T>(String op, [Map<String, dynamic>? params]) {
    if (_closed || _workerPort == null) {
      return Future.error(StateError('CaseDbClient já está fechado'));
    }
    final id = _nextReqId++;
    final completer = Completer<T>();
    _pending[id] = completer;
    _workerPort!.send({
      'id': id,
      'op': op,
      'params': params ?? const <String, dynamic>{},
    });
    return completer.future;
  }

  /// Loads case_meta, extractions, inconsistencies, model counts, file tag counts, and KPI totals (< 15 ms).
  Future<CaseSummary> loadSummary() async {
    final raw = await _call<Map<String, dynamic>>('loadSummary');
    final metaMap = Map<String, String>.from(raw['meta'] as Map);
    final extractions = (raw['extractions'] as List<dynamic>)
        .map((e) {
          final m = Map<String, dynamic>.from(e as Map);
          return ExtractionInfo(
            id: m['id'] as String,
            name: m['name'] as String,
            type: m['type'] as String,
            deviceName: m['device_name'] as String,
            fullName: m['full_name'] as String,
            indexNum: m['index_num'] as String,
            section: m['section'] as String,
            integrity: m['integrity'] as String,
            metadata: ExtractionInfo.parseMetadataJson(m['metadata_json'] as String),
          );
        })
        .toList();

    final inconsistencies = (raw['inconsistencies'] as List<dynamic>)
        .map((e) {
          final m = Map<String, dynamic>.from(e as Map);
          return InconsistencyItem(
            id: m['id'] as String,
            category: m['category'] as String,
            severity: m['severity'] as String,
            severityRank: m['severity_rank'] as int,
            summary: m['summary'] as String,
            description: m['description'] as String,
            totalCount: m['total_count'] as int,
            sampleEvidence:
                InconsistencyItem.parseEvidenceJson(m['sample_evidence_json'] as String),
          );
        })
        .toList();

    return CaseSummary(
      dbPath: dbPath,
      meta: CaseMeta(metaMap),
      extractions: extractions,
      inconsistencies: inconsistencies,
      modelCounts: Map<String, int>.from(raw['modelCounts'] as Map),
      fileTagCounts: Map<String, int>.from(raw['fileTagCounts'] as Map),
      filesAfterCutoffCount: raw['filesAfterCutoff'] as int,
      manipulatedFilesCount: raw['manipulatedFiles'] as int,
      totalFilesRetainedCount: raw['totalFilesRetained'] as int,
      importantDatabasesCount: raw['importantDatabases'] as int,
    );
  }

  /// Paginated artifact query; uses FTS5 MATCH when [searchQuery] is non-empty.
  Future<PageResult<ArtifactRow>> queryArtifacts({
    required String modelType,
    String? searchQuery,
    int limit = 200,
    int offset = 0,
  }) async {
    final raw = await _call<Map<String, dynamic>>('queryArtifacts', {
      'modelType': modelType,
      'searchQuery': searchQuery ?? '',
      'limit': limit,
      'offset': offset,
    });
    final items = (raw['items'] as List<dynamic>).map((e) {
      final m = Map<String, dynamic>.from(e as Map);
      return ArtifactRow(
        id: m['id'] as int,
        modelType: m['model_type'] as String,
        source: m['source'] as String,
        timestampUtc: m['timestamp_utc'] as String,
        hasValidTimestamp: (m['has_valid_timestamp'] as int) != 0,
        isAfterCutoff: (m['is_after_cutoff'] as int) != 0,
        title: m['title'] as String,
        subtitle: m['subtitle'] as String,
        deletedState: m['deleted_state'] as String,
      );
    }).toList();

    return PageResult<ArtifactRow>(
      items: items,
      totalCount: raw['totalCount'] as int,
      offset: offset,
      limit: limit,
    );
  }

  /// Loads `payload_json` of a single artifact for the side detail inspector.
  Future<ArtifactDetail?> getArtifactDetail(int id) async {
    final raw = await _call<Map<String, dynamic>?>('getArtifactDetail', {'id': id});
    if (raw == null) return null;
    final payloadStr = raw['payload_json'] as String;
    Map<String, dynamic> parsed = const {};
    try {
      final dec = jsonDecode(payloadStr);
      if (dec is Map<String, dynamic>) parsed = dec;
    } catch (_) {}

    return ArtifactDetail(
      row: ArtifactRow(
        id: raw['id'] as int,
        modelType: raw['model_type'] as String,
        source: raw['source'] as String,
        timestampUtc: raw['timestamp_utc'] as String,
        hasValidTimestamp: (raw['has_valid_timestamp'] as int) != 0,
        isAfterCutoff: (raw['is_after_cutoff'] as int) != 0,
        title: raw['title'] as String,
        subtitle: raw['subtitle'] as String,
        deletedState: raw['deleted_state'] as String,
      ),
      xmlId: raw['xml_id'] as String,
      extractionId: raw['extraction_id'] as String,
      payload: parsed,
      rawPayloadJson: payloadStr,
    );
  }

  /// Paginated files query supporting tag filter, manipulated-only filter, and path/name search.
  Future<PageResult<FileRow>> queryFiles({
    String? tag,
    bool onlyManipulated = false,
    bool onlyAfterCutoff = false,
    String? search,
    int limit = 200,
    int offset = 0,
  }) async {
    final raw = await _call<Map<String, dynamic>>('queryFiles', {
      'tag': tag ?? '',
      'onlyManipulated': onlyManipulated,
      'onlyAfterCutoff': onlyAfterCutoff,
      'search': search ?? '',
      'limit': limit,
      'offset': offset,
    });
    return PageResult<FileRow>(
      items: _mapFiles(raw['items'] as List<dynamic>),
      totalCount: raw['totalCount'] as int,
      offset: offset,
      limit: limit,
    );
  }

  /// Paginated query for the 30 important mobile databases identified post-cutoff.
  Future<PageResult<FileRow>> queryImportantDatabases({
    int limit = 200,
    int offset = 0,
  }) async {
    final raw = await _call<Map<String, dynamic>>('queryImportantDatabases', {
      'limit': limit,
      'offset': offset,
    });
    return PageResult<FileRow>(
      items: _mapFiles(raw['items'] as List<dynamic>),
      totalCount: raw['totalCount'] as int,
      offset: offset,
      limit: limit,
    );
  }

  /// Loads all forensic image entries from the `images` table.
  Future<List<ImageRow>> queryImages() async {
    final raw = await _call<List<dynamic>>('queryImages');
    return raw.map((e) {
      final m = Map<String, dynamic>.from(e as Map);
      return ImageRow(
        id: m['id'] as int,
        extractionId: m['extraction_id'] as String,
        imageKey: m['image_key'] as String,
        path: m['path'] as String,
        sizeBytes: m['size_bytes'] as int?,
        sizeRaw: m['size_raw'] as String,
        imageType: m['image_type'] as String,
        sha256: m['sha256'] as String,
      );
    }).toList();
  }

  List<FileRow> _mapFiles(List<dynamic> list) {
    return list.map((e) {
      final m = Map<String, dynamic>.from(e as Map);
      return FileRow(
        id: m['id'] as int,
        extractionId: m['extraction_id'] as String,
        fs: m['fs'] as String,
        fsid: m['fsid'] as String,
        tag: m['tag'] as String,
        fileName: m['file_name'] as String,
        physicalPath: m['physical_path'] as String,
        logicalPath: m['logical_path'] as String,
        sizeBytes: m['size_bytes'] as int,
        md5: m['md5'] as String,
        createdUtc: m['created_utc'] as String,
        modifiedUtc: m['modified_utc'] as String,
        isAfterCutoff: (m['is_after_cutoff'] as int) != 0,
        isTimestampManipulated: (m['is_timestamp_manipulated'] as int) != 0,
        importantDbDesc: m['important_db_desc'] as String,
      );
    }).toList();
  }

  /// Safely sanitizes free-text user input into an FTS5 prefix MATCH expression.
  static String buildFtsQuery(String input) {
    final tokens = input
        .trim()
        .split(RegExp(r'\s+'))
        .where((t) => t.isNotEmpty)
        .map((t) => '"${t.replaceAll('"', '""')}"*')
        .toList();
    return tokens.join(' ');
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    final iso = _isolate;
    ReceivePort? exitPort;
    if (iso != null) {
      exitPort = ReceivePort();
      iso.addOnExitListener(exitPort.sendPort);
    }
    try {
      _workerPort?.send({'op': 'close'});
    } catch (_) {}
    await _responseSub?.cancel();
    _responsePort?.close();
    for (final c in _pending.values) {
      if (!c.isCompleted) {
        c.completeError(StateError('CaseDbClient fechado'));
      }
    }
    _pending.clear();
    if (exitPort != null) {
      try {
        await exitPort.first.timeout(const Duration(milliseconds: 500));
      } catch (_) {
        iso?.kill(priority: Isolate.immediate);
      } finally {
        exitPort.close();
      }
    }
    _isolate = null;
  }
}

/// Top-level Isolate entry point holding the read-only SQLite handle.
void _dbWorkerEntry(List<dynamic> args) {
  final readyPort = args[0] as SendPort;
  final responsePort = args[1] as SendPort;
  final dbPath = args[2] as String;

  Database db;
  try {
    db = sqlite3.open(dbPath, mode: OpenMode.readOnly);
  } catch (e) {
    readyPort.send({'error': e.toString()});
    return;
  }

  final cmdPort = ReceivePort();
  readyPort.send(cmdPort.sendPort);

  cmdPort.listen((message) {
    if (message is! Map) return;
    final op = message['op'] as String?;
    if (op == 'close') {
      db.dispose();
      cmdPort.close();
      return;
    }

    final id = message['id'] as int;
    final params = Map<String, dynamic>.from(message['params'] as Map? ?? const {});

    try {
      final result = _handleWorkerOp(db, op ?? '', params);
      responsePort.send({'id': id, 'result': result});
    } catch (e) {
      responsePort.send({'id': id, 'error': e.toString()});
    }
  });
}

dynamic _handleWorkerOp(Database db, String op, Map<String, dynamic> params) {
  switch (op) {
    case 'loadSummary':
      return _workerLoadSummary(db);
    case 'queryArtifacts':
      return _workerQueryArtifacts(db, params);
    case 'getArtifactDetail':
      return _workerGetArtifactDetail(db, params['id'] as int);
    case 'queryFiles':
      return _workerQueryFiles(db, params);
    case 'queryImportantDatabases':
      return _workerQueryImportantDatabases(db, params);
    case 'queryImages':
      return _workerQueryImages(db);
    default:
      throw UnsupportedError('Operação SQLite desconhecida: $op');
  }
}

Map<String, dynamic> _workerLoadSummary(Database db) {
  final meta = <String, String>{};
  for (final row in db.select('SELECT key, value FROM case_meta')) {
    meta[row['key'].toString()] = row['value'].toString();
  }

  final extractions = db
      .select(
          'SELECT id, name, type, device_name, full_name, index_num, section, integrity, metadata_json FROM extractions ORDER BY id')
      .map((r) => {
            'id': r['id'].toString(),
            'name': r['name'].toString(),
            'type': r['type'].toString(),
            'device_name': r['device_name'].toString(),
            'full_name': r['full_name'].toString(),
            'index_num': r['index_num'].toString(),
            'section': r['section'].toString(),
            'integrity': r['integrity'].toString(),
            'metadata_json': r['metadata_json'].toString(),
          })
      .toList();

  final inconsistencies = db
      .select(
          'SELECT id, category, severity, severity_rank, summary, description, total_count, sample_evidence_json FROM inconsistencies ORDER BY severity_rank ASC, id ASC')
      .map((r) => {
            'id': r['id'].toString(),
            'category': r['category'].toString(),
            'severity': r['severity'].toString(),
            'severity_rank': (r['severity_rank'] as num).toInt(),
            'summary': r['summary'].toString(),
            'description': r['description'].toString(),
            'total_count': (r['total_count'] as num).toInt(),
            'sample_evidence_json': r['sample_evidence_json'].toString(),
          })
      .toList();

  final modelCounts = <String, int>{};
  for (final row in db.select(
      'SELECT model_type, COUNT(*) AS cnt FROM artifacts GROUP BY model_type ORDER BY cnt DESC, model_type ASC')) {
    modelCounts[row['model_type'].toString()] = (row['cnt'] as num).toInt();
  }

  final fileTagCounts = <String, int>{};
  for (final row in db.select(
      'SELECT tag, COUNT(*) AS cnt FROM files WHERE is_after_cutoff = 1 GROUP BY tag ORDER BY cnt DESC, tag ASC')) {
    fileTagCounts[row['tag'].toString()] = (row['cnt'] as num).toInt();
  }

  final filesAfter = (db
          .select('SELECT COUNT(*) AS cnt FROM files WHERE is_after_cutoff = 1')
          .first['cnt'] as num)
      .toInt();
  final manipFiles = (db
          .select('SELECT COUNT(*) AS cnt FROM files WHERE is_timestamp_manipulated = 1')
          .first['cnt'] as num)
      .toInt();
  final totalFiles = (db.select('SELECT COUNT(*) AS cnt FROM files').first['cnt'] as num).toInt();
  final importantDBs = (db
          .select("SELECT COUNT(*) AS cnt FROM files WHERE important_db_desc != ''")
          .first['cnt'] as num)
      .toInt();

  return {
    'meta': meta,
    'extractions': extractions,
    'inconsistencies': inconsistencies,
    'modelCounts': modelCounts,
    'fileTagCounts': fileTagCounts,
    'filesAfterCutoff': filesAfter,
    'manipulatedFiles': manipFiles,
    'totalFilesRetained': totalFiles,
    'importantDatabases': importantDBs,
  };
}

Map<String, dynamic> _workerQueryArtifacts(Database db, Map<String, dynamic> params) {
  final modelType = params['modelType'] as String;
  final search = (params['searchQuery'] as String? ?? '').trim();
  final limit = params['limit'] as int? ?? 200;
  final offset = params['offset'] as int? ?? 0;

  ResultSet rows;
  int totalCount;

  if (search.isEmpty) {
    totalCount = (db.select(
      'SELECT COUNT(*) AS cnt FROM artifacts WHERE model_type = ?',
      [modelType],
    ).first['cnt'] as num)
        .toInt();
    rows = db.select(
      '''SELECT id, model_type, source, timestamp_utc, has_valid_timestamp, is_after_cutoff, title, subtitle, deleted_state
         FROM artifacts
         WHERE model_type = ?
         ORDER BY timestamp_epoch DESC, id DESC
         LIMIT ? OFFSET ?''',
      [modelType, limit, offset],
    );
  } else {
    final ftsQuery = CaseDbClient.buildFtsQuery(search);
    totalCount = (db.select(
      '''SELECT COUNT(*) AS cnt
         FROM artifacts a
         JOIN artifacts_fts f ON a.id = f.rowid
         WHERE artifacts_fts MATCH ? AND a.model_type = ?''',
      [ftsQuery, modelType],
    ).first['cnt'] as num)
        .toInt();
    rows = db.select(
      '''SELECT a.id, a.model_type, a.source, a.timestamp_utc, a.has_valid_timestamp, a.is_after_cutoff, a.title, a.subtitle, a.deleted_state
         FROM artifacts a
         JOIN artifacts_fts f ON a.id = f.rowid
         WHERE artifacts_fts MATCH ? AND a.model_type = ?
         ORDER BY a.timestamp_epoch DESC, a.id DESC
         LIMIT ? OFFSET ?''',
      [ftsQuery, modelType, limit, offset],
    );
  }

  final items = rows
      .map((r) => {
            'id': (r['id'] as num).toInt(),
            'model_type': r['model_type'].toString(),
            'source': r['source'].toString(),
            'timestamp_utc': r['timestamp_utc'].toString(),
            'has_valid_timestamp': (r['has_valid_timestamp'] as num).toInt(),
            'is_after_cutoff': (r['is_after_cutoff'] as num).toInt(),
            'title': r['title'].toString(),
            'subtitle': r['subtitle'].toString(),
            'deleted_state': r['deleted_state'].toString(),
          })
      .toList();

  return {'totalCount': totalCount, 'items': items};
}

Map<String, dynamic>? _workerGetArtifactDetail(Database db, int id) {
  final rows = db.select(
    '''SELECT id, xml_id, model_type, extraction_id, source, deleted_state,
              timestamp_utc, has_valid_timestamp, is_after_cutoff, title, subtitle, payload_json
       FROM artifacts WHERE id = ? LIMIT 1''',
    [id],
  );
  if (rows.isEmpty) return null;
  final r = rows.first;
  return {
    'id': (r['id'] as num).toInt(),
    'xml_id': r['xml_id'].toString(),
    'model_type': r['model_type'].toString(),
    'extraction_id': r['extraction_id'].toString(),
    'source': r['source'].toString(),
    'deleted_state': r['deleted_state'].toString(),
    'timestamp_utc': r['timestamp_utc'].toString(),
    'has_valid_timestamp': (r['has_valid_timestamp'] as num).toInt(),
    'is_after_cutoff': (r['is_after_cutoff'] as num).toInt(),
    'title': r['title'].toString(),
    'subtitle': r['subtitle'].toString(),
    'payload_json': r['payload_json'].toString(),
  };
}

Map<String, dynamic> _workerQueryFiles(Database db, Map<String, dynamic> params) {
  final tag = (params['tag'] as String? ?? '').trim();
  final onlyManipulated = params['onlyManipulated'] == true;
  final onlyAfterCutoff = params['onlyAfterCutoff'] == true;
  final search = (params['search'] as String? ?? '').trim();
  final limit = params['limit'] as int? ?? 200;
  final offset = params['offset'] as int? ?? 0;

  final where = <String>[];
  final args = <Object?>[];

  if (onlyManipulated) {
    where.add('is_timestamp_manipulated = 1');
  }
  if (onlyAfterCutoff) {
    where.add('is_after_cutoff = 1');
  }
  if (tag.isNotEmpty) {
    where.add('tag = ?');
    args.add(tag);
  }
  if (search.isNotEmpty) {
    where.add('(file_name LIKE ? OR logical_path LIKE ? OR physical_path LIKE ?)');
    final pat = '%$search%';
    args.addAll([pat, pat, pat]);
  }

  final whereClause = where.isEmpty ? '' : 'WHERE ${where.join(' AND ')}';
  final totalCount = (db
          .select('SELECT COUNT(*) AS cnt FROM files $whereClause', args)
          .first['cnt'] as num)
      .toInt();

  final rows = db.select(
    '''SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path,
              size_bytes, md5, created_utc, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc
       FROM files $whereClause
       ORDER BY is_timestamp_manipulated DESC, modified_epoch DESC, id DESC
       LIMIT ? OFFSET ?''',
    [...args, limit, offset],
  );

  return {'totalCount': totalCount, 'items': _rowsToFileMaps(rows)};
}

Map<String, dynamic> _workerQueryImportantDatabases(Database db, Map<String, dynamic> params) {
  final limit = params['limit'] as int? ?? 200;
  final offset = params['offset'] as int? ?? 0;

  final totalCount = (db
          .select("SELECT COUNT(*) AS cnt FROM files WHERE important_db_desc != ''")
          .first['cnt'] as num)
      .toInt();

  final rows = db.select(
    '''SELECT id, extraction_id, fs, fsid, tag, file_name, physical_path, logical_path,
              size_bytes, md5, created_utc, modified_utc, is_after_cutoff, is_timestamp_manipulated, important_db_desc
       FROM files
       WHERE important_db_desc != ''
       ORDER BY modified_epoch DESC, id DESC
       LIMIT ? OFFSET ?''',
    [limit, offset],
  );

  return {'totalCount': totalCount, 'items': _rowsToFileMaps(rows)};
}

List<Map<String, dynamic>> _rowsToFileMaps(ResultSet rows) {
  return rows
      .map((r) => {
            'id': (r['id'] as num).toInt(),
            'extraction_id': r['extraction_id'].toString(),
            'fs': r['fs'].toString(),
            'fsid': r['fsid'].toString(),
            'tag': r['tag'].toString(),
            'file_name': r['file_name'].toString(),
            'physical_path': r['physical_path'].toString(),
            'logical_path': r['logical_path'].toString(),
            'size_bytes': (r['size_bytes'] as num).toInt(),
            'md5': r['md5'].toString(),
            'created_utc': r['created_utc'].toString(),
            'modified_utc': r['modified_utc'].toString(),
            'is_after_cutoff': (r['is_after_cutoff'] as num).toInt(),
            'is_timestamp_manipulated': (r['is_timestamp_manipulated'] as num).toInt(),
            'important_db_desc': r['important_db_desc'].toString(),
          })
      .toList();
}

List<Map<String, dynamic>> _workerQueryImages(Database db) {
  final rows = db.select(
    'SELECT id, extraction_id, image_key, path, size_bytes, size_raw, image_type, sha256 FROM images ORDER BY id ASC',
  );
  return rows
      .map((r) => {
            'id': (r['id'] as num).toInt(),
            'extraction_id': r['extraction_id'].toString(),
            'image_key': r['image_key'].toString(),
            'path': r['path'].toString(),
            'size_bytes': r['size_bytes'] == null ? null : (r['size_bytes'] as num).toInt(),
            'size_raw': r['size_raw'].toString(),
            'image_type': r['image_type'].toString(),
            'sha256': r['sha256'].toString(),
          })
      .toList();
}
