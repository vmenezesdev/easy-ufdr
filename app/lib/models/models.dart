import 'dart:convert';

class InspectCandidate {
  final String id;
  final String filename;
  final int sizeBytes;
  final String sourceType;
  final List<String> containerPaths;
  final List<String> entryPath;
  final String label;
  final bool isPrimaryReport;

  const InspectCandidate({
    required this.id,
    required this.filename,
    required this.sizeBytes,
    required this.sourceType,
    required this.containerPaths,
    required this.entryPath,
    required this.label,
    required this.isPrimaryReport,
  });

  factory InspectCandidate.fromJson(Map<String, dynamic> json) {
    return InspectCandidate(
      id: (json['id'] ?? '').toString(),
      filename: (json['filename'] ?? '').toString(),
      sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
      sourceType: (json['source_type'] ?? 'xml').toString(),
      containerPaths: (json['container_paths'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      entryPath: (json['entry_path'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      label: (json['label'] ?? '').toString(),
      isPrimaryReport: json['is_primary_report'] == true,
    );
  }
}

class InspectResult {
  final List<InspectCandidate> candidates;
  final List<String> checksumFiles;
  final List<String> existingDbs;
  final List<String> warnings;

  const InspectResult({
    required this.candidates,
    required this.checksumFiles,
    required this.existingDbs,
    required this.warnings,
  });

  factory InspectResult.fromJson(Map<String, dynamic> json) {
    return InspectResult(
      candidates: (json['candidates'] as List<dynamic>? ?? const [])
          .map((e) => InspectCandidate.fromJson(e as Map<String, dynamic>))
          .toList(),
      checksumFiles: (json['checksum_files'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      existingDbs: (json['existing_dbs'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
      warnings: (json['warnings'] as List<dynamic>? ?? const [])
          .map((e) => e.toString())
          .toList(),
    );
  }
}

class EngineVersionInfo {
  final String engine;
  final String version;
  final int schemaVersion;
  final String goVersion;

  const EngineVersionInfo({
    required this.engine,
    required this.version,
    required this.schemaVersion,
    required this.goVersion,
  });

  factory EngineVersionInfo.fromJson(Map<String, dynamic> json) {
    return EngineVersionInfo(
      engine: (json['engine'] ?? 'ufdr-engine').toString(),
      version: (json['version'] ?? '2.0.0').toString(),
      schemaVersion: (json['schema_version'] as num?)?.toInt() ?? 2,
      goVersion: (json['go'] ?? '').toString(),
    );
  }

  String get display => '$engine $version';
}

class ProgressEvent {
  final String stage;
  final int pct;
  final int bytesRead;
  final int bytesTotal;
  final int filesSeen;
  final int filesKept;
  final int modelsSeen;
  final int modelsKept;
  final int elapsedMs;
  final String message;
  final String? dbPath;
  final String? code;

  const ProgressEvent({
    required this.stage,
    this.pct = 0,
    this.bytesRead = 0,
    this.bytesTotal = 0,
    this.filesSeen = 0,
    this.filesKept = 0,
    this.modelsSeen = 0,
    this.modelsKept = 0,
    this.elapsedMs = 0,
    this.message = '',
    this.dbPath,
    this.code,
  });

  bool get isError => stage == 'error';
  bool get isDone => stage == 'done';

  factory ProgressEvent.fromJson(Map<String, dynamic> json) {
    return ProgressEvent(
      stage: (json['stage'] ?? '').toString(),
      pct: (json['pct'] as num?)?.toInt() ?? 0,
      bytesRead: (json['bytes_read'] as num?)?.toInt() ?? 0,
      bytesTotal: (json['bytes_total'] as num?)?.toInt() ?? 0,
      filesSeen: (json['files_seen'] as num?)?.toInt() ?? 0,
      filesKept: (json['files_kept'] as num?)?.toInt() ?? 0,
      modelsSeen: (json['models_seen'] as num?)?.toInt() ?? 0,
      modelsKept: (json['models_kept'] as num?)?.toInt() ?? 0,
      elapsedMs: (json['elapsed_ms'] as num?)?.toInt() ?? 0,
      message: (json['message'] ?? '').toString(),
      dbPath: json['db_path']?.toString(),
      code: json['code']?.toString(),
    );
  }
}

class AnalyzeRequest {
  final List<String> inputPaths;
  final List<String> entryPath;
  final String cutoff;
  final String timezone;
  final bool allTimestamps;
  final String? checksumPath;
  final String clientName;
  final String caseLabel;
  final String outPath;

  const AnalyzeRequest({
    required this.inputPaths,
    this.entryPath = const [],
    required this.cutoff,
    this.timezone = 'UTC-3',
    this.allTimestamps = false,
    this.checksumPath,
    this.clientName = '',
    this.caseLabel = '',
    required this.outPath,
  });
}

class CaseMeta {
  final Map<String, String> raw;

  const CaseMeta(this.raw);

  String get(String key, [String fallback = '']) => raw[key] ?? fallback;

  String get schemaVersion => get('schema_version', '2');
  String get engineVersion => get('engine_version');
  String get analysisTimestampUtc => get('analysis_timestamp_utc');
  String get cutoffUtc => get('cutoff_utc');
  int get cutoffEpoch => int.tryParse(get('cutoff_epoch')) ?? 0;
  String get timezoneOffset => get('timezone_offset', 'UTC-3');
  String get clientName => get('client_name');
  String get caseLabel => get('case_label');
  String get xmlFilename => get('xml_filename');
  int get xmlSizeBytes => int.tryParse(get('xml_size_bytes')) ?? 0;
  String get xmlSha256 => get('xml_sha256');
  String get containerSha256 => get('container_sha256');
  String get containerModTimeUtc => get('container_mod_time_utc');
  String get checksumExpected => get('checksum_expected');
  String get checksumStatus => get('checksum_status', 'not_provided');
  String get checksumModTimeUtc => get('checksum_mod_time_utc');
  String get resultHash => get('result_hash');
  String get projectId => get('project_id');
  String get projectName => get('project_name');
  String get reportVersion => get('report_version');
  String get examinerName => get('examiner_name');
  String get caseNumber => get('case_number');
  String get caseName => get('case_name');
  String get caseLocation => get('case_location');
  String get evidenceNumber => get('evidence_number');
  String get malwareScanPerformed => get('malware_scan_performed');
  int get totalFilesSeen => int.tryParse(get('total_files_seen')) ?? 0;
  int get totalModelsSeen => int.tryParse(get('total_models_seen')) ?? 0;
  bool get allTimestampsMode => get('all_timestamps_mode') == 'true';

  String get displayTitle {
    if (caseLabel.trim().isNotEmpty) return caseLabel.trim();
    if (caseName.trim().isNotEmpty) return caseName.trim();
    if (projectName.trim().isNotEmpty) return projectName.trim();
    if (xmlFilename.trim().isNotEmpty) return xmlFilename.trim();
    return 'Caso UFDR';
  }
}

class ExtractionInfo {
  final String id;
  final String name;
  final String type;
  final String deviceName;
  final String fullName;
  final String indexNum;
  final String section;
  final String integrity;
  final Map<String, dynamic> metadata;

  const ExtractionInfo({
    required this.id,
    required this.name,
    required this.type,
    required this.deviceName,
    required this.fullName,
    required this.indexNum,
    required this.section,
    required this.integrity,
    required this.metadata,
  });

  String get translatedType {
    final lower = type.toLowerCase();
    if (lower.contains('filesystem') || lower.contains('file system')) {
      return 'Sistema de Arquivos Completo';
    }
    if (lower.contains('physical')) return 'Extração Física';
    if (lower.contains('logical')) return 'Extração Lógica';
    if (lower.contains('cloud')) return 'Extração em Nuvem';
    if (lower.contains('backup')) return 'Backup';
    return type.isEmpty ? 'Não especificado' : type;
  }

  static Map<String, dynamic> parseMetadataJson(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) return decoded;
    } catch (_) {}
    return const {};
  }
}

class InconsistencyItem {
  final String id;
  final String category;
  final String severity;
  final int severityRank;
  final String summary;
  final String description;
  final int totalCount;
  final List<dynamic> sampleEvidence;

  const InconsistencyItem({
    required this.id,
    required this.category,
    required this.severity,
    required this.severityRank,
    required this.summary,
    required this.description,
    required this.totalCount,
    required this.sampleEvidence,
  });

  String get severityLabel {
    switch (severity.toLowerCase()) {
      case 'critical':
        return 'Crítica';
      case 'high':
        return 'Alta';
      case 'medium':
        return 'Média';
      case 'low':
        return 'Baixa';
      default:
        return severity;
    }
  }

  static List<dynamic> parseEvidenceJson(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is List<dynamic>) return decoded;
    } catch (_) {}
    return const [];
  }
}

class CaseSummary {
  final String dbPath;
  final CaseMeta meta;
  final List<ExtractionInfo> extractions;
  final List<InconsistencyItem> inconsistencies;
  final Map<String, int> modelCounts;
  final Map<String, int> fileTagCounts;
  final int filesAfterCutoffCount;
  final int manipulatedFilesCount;
  final int totalFilesRetainedCount;
  final int importantDatabasesCount;

  const CaseSummary({
    required this.dbPath,
    required this.meta,
    required this.extractions,
    required this.inconsistencies,
    required this.modelCounts,
    required this.fileTagCounts,
    required this.filesAfterCutoffCount,
    required this.manipulatedFilesCount,
    required this.totalFilesRetainedCount,
    required this.importantDatabasesCount,
  });

  int get totalArtifacts =>
      modelCounts.values.fold(0, (sum, count) => sum + count);
}

class ArtifactRow {
  final int id;
  final String modelType;
  final String source;
  final String timestampUtc;
  final bool hasValidTimestamp;
  final bool isAfterCutoff;
  final String title;
  final String subtitle;
  final String deletedState;

  const ArtifactRow({
    required this.id,
    required this.modelType,
    required this.source,
    required this.timestampUtc,
    required this.hasValidTimestamp,
    required this.isAfterCutoff,
    required this.title,
    required this.subtitle,
    required this.deletedState,
  });
}

class ArtifactDetail {
  final ArtifactRow row;
  final String xmlId;
  final String extractionId;
  final Map<String, dynamic> payload;
  final String rawPayloadJson;

  const ArtifactDetail({
    required this.row,
    required this.xmlId,
    required this.extractionId,
    required this.payload,
    required this.rawPayloadJson,
  });
}

class FileRow {
  final int id;
  final String extractionId;
  final String fs;
  final String fsid;
  final String tag;
  final String fileName;
  final String physicalPath;
  final String logicalPath;
  final int sizeBytes;
  final String md5;
  final String createdUtc;
  final String modifiedUtc;
  final bool isAfterCutoff;
  final bool isTimestampManipulated;
  final String importantDbDesc;

  const FileRow({
    required this.id,
    required this.extractionId,
    required this.fs,
    required this.fsid,
    required this.tag,
    required this.fileName,
    required this.physicalPath,
    required this.logicalPath,
    required this.sizeBytes,
    required this.md5,
    required this.createdUtc,
    required this.modifiedUtc,
    required this.isAfterCutoff,
    required this.isTimestampManipulated,
    required this.importantDbDesc,
  });
}

class ImageRow {
  final int id;
  final String extractionId;
  final String imageKey;
  final String path;
  final int? sizeBytes;
  final String sizeRaw;
  final String imageType;
  final String sha256;

  const ImageRow({
    required this.id,
    required this.extractionId,
    required this.imageKey,
    required this.path,
    required this.sizeBytes,
    required this.sizeRaw,
    required this.imageType,
    required this.sha256,
  });
}

class PageResult<T> {
  final List<T> items;
  final int totalCount;
  final int offset;
  final int limit;

  const PageResult({
    required this.items,
    required this.totalCount,
    required this.offset,
    required this.limit,
  });
}

class HistoryEntry {
  final String dbPath;
  final int fileSizeBytes;
  final DateTime modifiedAt;
  final CaseMeta meta;

  const HistoryEntry({
    required this.dbPath,
    required this.fileSizeBytes,
    required this.modifiedAt,
    required this.meta,
  });
}

String formatFileSize(int bytes) {
  if (bytes < 1024) return '$bytes B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  double val = bytes / 1024.0;
  int idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return '${val.toStringAsFixed(1)} ${units[idx]}';
}
