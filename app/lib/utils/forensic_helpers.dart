import 'package:intl/intl.dart';

import '../models/models.dart';

/// Preset filter when deep-linking from Triagem into the Files tab in Análise Pericial.
enum FilesFilterPreset {
  allAfterCutoff,
  manipulatedOnly,
  all,
}

enum VerdictLevel { critical, high, medium, clean }

class CaseVerdict {
  final VerdictLevel level;
  final String badge;
  final String headline;
  final String subheadline;
  final int totalFindings;
  final int totalOccurrences;

  const CaseVerdict({
    required this.level,
    required this.badge,
    required this.headline,
    required this.subheadline,
    required this.totalFindings,
    required this.totalOccurrences,
  });

  String get severityKey {
    switch (level) {
      case VerdictLevel.critical:
        return 'critical';
      case VerdictLevel.high:
        return 'high';
      case VerdictLevel.medium:
        return 'medium';
      case VerdictLevel.clean:
        return 'ok';
    }
  }
}

enum CheckStatus { failedCritical, failedHigh, warning, passed, info }

class ConsistencyCheckItem {
  final String id;
  final String title;
  final String statusLabel;
  final String detail;
  final CheckStatus status;
  final int count;
  final int targetDetailedTab;
  final FilesFilterPreset? targetFilesPreset;

  const ConsistencyCheckItem({
    required this.id,
    required this.title,
    required this.statusLabel,
    required this.detail,
    required this.status,
    required this.count,
    required this.targetDetailedTab,
    this.targetFilesPreset,
  });
}

class InconsistencyGuide {
  final String plainTitle;
  final String whyItMatters;
  final List<String> expertChecks;
  final int targetTab;
  final FilesFilterPreset? targetFilesPreset;
  final String drillDownLabel;

  const InconsistencyGuide({
    required this.plainTitle,
    required this.whyItMatters,
    required this.expertChecks,
    required this.targetTab,
    this.targetFilesPreset,
    required this.drillDownLabel,
  });
}

/// Formats Portuguese singular/plural counts cleanly (e.g. "1 arquivo" / "3 arquivos").
String pluralize(int count, String singular, String plural) {
  return '$count ${count == 1 ? singular : plural}';
}

/// Parses timezone offset strings like `UTC-3`, `UTC+02:00`, `-03:00`, `UTC`.
Duration parseTimezoneOffset(String tz) {
  final s = tz.trim().toUpperCase();
  if (s.isEmpty || s == 'UTC' || s == 'GMT' || s == 'Z') {
    return Duration.zero;
  }
  final m =
      RegExp(r'^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$').firstMatch(s);
  if (m == null) return const Duration(hours: -3);
  final sign = m.group(1) == '-' ? -1 : 1;
  final hours = int.tryParse(m.group(2) ?? '0') ?? 0;
  final mins = int.tryParse(m.group(3) ?? '0') ?? 0;
  return Duration(minutes: sign * (hours * 60 + mins));
}

/// Formats an ISO-8601 UTC timestamp in the case's local timezone (dd/MM/yyyy HH:mm[:ss]).
String formatLocalTimestamp(
  String utcIso,
  String tzOffset, {
  bool includeSeconds = false,
  bool includeTz = true,
}) {
  final raw = utcIso.trim();
  if (raw.isEmpty) return '—';
  final dt = DateTime.tryParse(raw);
  if (dt == null) return raw;
  final offset = parseTimezoneOffset(tzOffset);
  final local = dt.toUtc().add(offset);
  final fmt =
      DateFormat(includeSeconds ? 'dd/MM/yyyy HH:mm:ss' : 'dd/MM/yyyy HH:mm');
  final tzLabel = tzOffset.trim().isEmpty ? 'UTC' : tzOffset.trim();
  return includeTz ? '${fmt.format(local)} ($tzLabel)' : fmt.format(local);
}

/// Computes human-readable time delta when ModifyTime < CreationTime.
String formatTimeInversionDelta(String createdUtc, String modifiedUtc) {
  final c = DateTime.tryParse(createdUtc.trim());
  final m = DateTime.tryParse(modifiedUtc.trim());
  if (c == null || m == null) return '';
  final diff = c.toUtc().difference(m.toUtc());
  if (diff.inSeconds <= 0) return '';
  final days = diff.inDays;
  final hours = diff.inHours % 24;
  final mins = diff.inMinutes % 60;
  if (days > 0) {
    return 'Modificado ${days}d ${hours}h antes da criação';
  }
  if (hours > 0) {
    return 'Modificado ${hours}h ${mins}min antes da criação';
  }
  if (mins > 0) {
    return 'Modificado ${mins}min antes da criação';
  }
  return 'Modificado ${diff.inSeconds}s antes da criação';
}

/// Human-friendly Portuguese title for engine inconsistency category codes.
String translateInconsistencyCategory(String category) {
  switch (category) {
    case 'MODIFY_TIME_MANIPULATION':
      return 'Inversão temporal (M < C)';
    case 'FILES_AFTER_DATE':
      return 'Alterações pós-apreensão';
    case 'METADATA_ALERT':
      return 'Integridade e formalidades';
    default:
      return category;
  }
}

/// Evaluates the overall legal/forensic triage verdict for a case.
CaseVerdict evaluateCaseVerdict(CaseSummary summary) {
  final incs = summary.inconsistencies;
  final totalOccurrences = incs.fold<int>(0, (sum, i) => sum + i.totalCount);

  if (incs.isEmpty) {
    return const CaseVerdict(
      level: VerdictLevel.clean,
      badge: 'Sem alertas',
      headline: 'Nenhuma inconsistência automática detectada',
      subheadline:
          'Os 5 critérios automáticos de consistência temporal, integridade e formalidades não acusaram anomalias para a data da apreensão informada.',
      totalFindings: 0,
      totalOccurrences: 0,
    );
  }

  final hasCritical = incs.any((i) => i.severity.toLowerCase() == 'critical');
  final hasHigh = incs.any((i) => i.severity.toLowerCase() == 'high');
  final hasChecksumMismatch = summary.meta.checksumStatus == 'mismatch';

  if (hasCritical || hasChecksumMismatch) {
    return CaseVerdict(
      level: VerdictLevel.critical,
      badge: 'Inconsistência crítica',
      headline: 'Indícios graves de inconsistência na prova digital',
      subheadline:
          'Foram encontrados achados críticos (${pluralize(incs.length, 'categoria', 'categorias')}, ${pluralize(totalOccurrences, 'ocorrência', 'ocorrências')}) relevantes para impugnação ou quesitação pericial.',
      totalFindings: incs.length,
      totalOccurrences: totalOccurrences,
    );
  }

  if (hasHigh) {
    return CaseVerdict(
      level: VerdictLevel.high,
      badge: 'Atenção · Alta',
      headline: 'Alterações pós-apreensão ou alertas de integridade',
      subheadline:
          'Foram identificadas ${pluralize(incs.length, 'categoria', 'categorias')} de inconsistência (${pluralize(totalOccurrences, 'ocorrência', 'ocorrências')}) relevantes para revisão da cadeia de custódia e análise pericial.',
      totalFindings: incs.length,
      totalOccurrences: totalOccurrences,
    );
  }

  return CaseVerdict(
    level: VerdictLevel.medium,
    badge: 'Alerta formal',
    headline: 'Alertas formais nos metadados do relatório UFDR',
    subheadline:
        'Não houve indício de inversão temporal ou alteração pós-apreensão, mas há ${pluralize(incs.length, 'ponto formal', 'pontos formais')} nos metadados do relatório UFDR para verificação.',
    totalFindings: incs.length,
    totalOccurrences: totalOccurrences,
  );
}

/// Evaluates the 5 automatic consistency checks so both failed and passed criteria are visible.
List<ConsistencyCheckItem> evaluateConsistencyChecks(CaseSummary summary) {
  final meta = summary.meta;

  // 1. Temporal inversion (ModifyTime < CreationTime)
  final manipCount = summary.manipulatedFilesCount;
  final checkManip = ConsistencyCheckItem(
    id: 'check-manip',
    title: 'Inversão temporal (M < C)',
    statusLabel: manipCount > 0 ? 'Crítica' : 'Conforme',
    detail: manipCount > 0
        ? '${pluralize(manipCount, 'arquivo', 'arquivos')} com modificação anterior à criação'
        : 'Nenhum arquivo com inversão temporal detectado',
    status: manipCount > 0 ? CheckStatus.failedCritical : CheckStatus.passed,
    count: manipCount,
    targetDetailedTab: 2,
    targetFilesPreset: FilesFilterPreset.manipulatedOnly,
  );

  // 2. Files modified on or after seizure cutoff
  final afterCount = summary.filesAfterCutoffCount;
  final checkAfter = ConsistencyCheckItem(
    id: 'check-after',
    title: 'Alterações pós-apreensão',
    statusLabel: afterCount > 0 ? 'Alta' : 'Conforme',
    detail: afterCount > 0
        ? '${pluralize(afterCount, 'arquivo modificado', 'arquivos modificados')} na data da apreensão ou após'
        : 'Nenhum arquivo modificado após a data da apreensão',
    status: afterCount > 0 ? CheckStatus.failedHigh : CheckStatus.passed,
    count: afterCount,
    targetDetailedTab: 2,
    targetFilesPreset: FilesFilterPreset.allAfterCutoff,
  );

  // 3. Critical device databases active post-seizure
  final dbCount = summary.importantDatabasesCount;
  final checkMobileDbs = ConsistencyCheckItem(
    id: 'check-dbs',
    title: 'Bancos críticos do aparelho',
    statusLabel: dbCount > 0 ? 'Atenção' : 'Conforme',
    detail: dbCount > 0
        ? '${pluralize(dbCount, 'banco', 'bancos')} de apps ou sistema com atividade pós-apreensão'
        : 'Nenhum dos 30 bancos monitorados (WhatsApp, SMS, chamadas) alterado pós-apreensão',
    status: dbCount > 0 ? CheckStatus.warning : CheckStatus.passed,
    count: dbCount,
    targetDetailedTab: 3,
  );

  // 4. Chain of custody: Checksum SHA-256 & UFDIntegrity
  final failedExtractions = summary.extractions
      .where((e) => e.integrity.trim().isNotEmpty && !_isIntegrityOk(e.integrity))
      .length;
  final checksumStatus = meta.checksumStatus;
  late final ConsistencyCheckItem checkIntegrity;
  if (checksumStatus == 'mismatch' || failedExtractions > 0) {
    final reasons = <String>[
      if (checksumStatus == 'mismatch')
        'SHA-256 do pacote UFDR diverge do checksum fornecido',
      if (failedExtractions > 0)
        '${pluralize(failedExtractions, 'extração', 'extrações')} com falha de integridade (UFDIntegrity)',
    ];
    checkIntegrity = ConsistencyCheckItem(
      id: 'check-integrity',
      title: 'Cadeia de custódia e integridade',
      statusLabel: 'Divergência',
      detail: reasons.join(' · '),
      status: CheckStatus.failedCritical,
      count: (checksumStatus == 'mismatch' ? 1 : 0) + failedExtractions,
      targetDetailedTab: 4,
    );
  } else if (checksumStatus == 'match') {
    checkIntegrity = const ConsistencyCheckItem(
      id: 'check-integrity',
      title: 'Cadeia de custódia e integridade',
      statusLabel: 'Verificado',
      detail:
          'SHA-256 confere com o arquivo de checksum fornecido e extrações íntegras',
      status: CheckStatus.passed,
      count: 0,
      targetDetailedTab: 4,
    );
  } else {
    checkIntegrity = const ConsistencyCheckItem(
      id: 'check-integrity',
      title: 'Cadeia de custódia e integridade',
      statusLabel: 'Hash calculado',
      detail:
          'SHA-256 calculado e registrado (nenhum arquivo .sha256 externo fornecido)',
      status: CheckStatus.info,
      count: 0,
      targetDetailedTab: 4,
    );
  }

  // 5. Formal UFDR report metadata (Examiner & Malware scan)
  final missingExaminer = meta.examinerName.trim().isEmpty ||
      meta.examinerName.trim().toLowerCase() == 'n/a';
  final malwareRaw = meta.malwareScanPerformed.trim();
  final malwareNotDone = malwareRaw.isNotEmpty && !_isMalwareOk(malwareRaw);
  final formalIssues = (missingExaminer ? 1 : 0) + (malwareNotDone ? 1 : 0);

  final formalDetails = <String>[
    if (missingExaminer) 'Nome do examinador ausente ou N/A',
    if (malwareNotDone) 'Varredura de malware não realizada ($malwareRaw)',
  ];

  final checkFormal = ConsistencyCheckItem(
    id: 'check-formal',
    title: 'Formalidades do relatório UFDR',
    statusLabel: formalIssues > 0 ? 'Alerta' : 'Conforme',
    detail: formalIssues > 0
        ? formalDetails.join(' · ')
        : 'Examinador identificado (${meta.examinerName}) e formalidades preenchidas',
    status: formalIssues > 0 ? CheckStatus.warning : CheckStatus.passed,
    count: formalIssues,
    targetDetailedTab: 4,
  );

  return [
    checkManip,
    checkAfter,
    checkMobileDbs,
    checkIntegrity,
    checkFormal,
  ];
}

bool _isIntegrityOk(String val) {
  return RegExp(r'^(pass|ok|good|success)$', caseSensitive: false)
      .hasMatch(val.trim());
}

bool _isMalwareOk(String val) {
  return RegExp(r'^(yes|true|sim)$', caseSensitive: false).hasMatch(val.trim());
}

/// Provides legal-friendly explanations and forensic verification checklists per category.
InconsistencyGuide guideForInconsistency(InconsistencyItem item) {
  switch (item.category) {
    case 'MODIFY_TIME_MANIPULATION':
      return InconsistencyGuide(
        plainTitle:
            'Inversão temporal: arquivos modificados antes da criação',
        whyItMatters:
            'No funcionamento regular de um sistema de arquivos, um arquivo não deveria registrar modificação anterior à sua própria criação. Esse achado pode indicar alteração do relógio do aparelho, cópia ou restauração anômala ou falha na preservação temporal — ponto relevante para esclarecimento técnico ou quesitação pericial.',
        expertChecks: const [
          'Comparar CreationTime, ModifyTime e AccessTime nos arquivos listados e verificar o sistema de arquivos (APFS/EXT4/FAT).',
          'Distinguir bancos de dados de mensageria e arquivos de usuário de arquivos de sistema ou restauração de backup.',
          'Cruzar com logs de alteração de relógio/fuso do dispositivo e com a imagem original (hash SHA-256).',
        ],
        targetTab: 2,
        targetFilesPreset: FilesFilterPreset.manipulatedOnly,
        drillDownLabel:
            'Inspecionar ${pluralize(item.totalCount, 'arquivo', 'arquivos')} com inversão (M < C)',
      );

    case 'FILES_AFTER_DATE':
      return InconsistencyGuide(
        plainTitle: 'Atividade registrada no aparelho após a apreensão',
        whyItMatters:
            'Foram localizados arquivos com data de modificação igual ou posterior ao momento informado da apreensão. Isso pode sinalizar que o dispositivo permaneceu ligado, recebeu notificações ou sincronizações sem isolamento de rede (modo avião ou gaiola de Faraday) ou sofreu interação após a arrecadação — aspecto central da cadeia de custódia (CPP, arts. 158-A a 158-F).',
        expertChecks: const [
          'Confirmar o fuso horário exato do Auto de Apreensão versus o fuso configurado na extração.',
          'Distinguir modificações automáticas de sistema (caches, logs de boot durante a extração) de alterações em bancos críticos (WhatsApp, SMS, fotos, notas).',
          'Verificar se há registro de desligamento/modo avião e hora exata de início da extração nos metadados do UFDR.',
        ],
        targetTab: 2,
        targetFilesPreset: FilesFilterPreset.allAfterCutoff,
        drillDownLabel:
            'Inspecionar ${pluralize(item.totalCount, 'arquivo', 'arquivos')} pós-apreensão',
      );

    case 'METADATA_ALERT':
      return InconsistencyGuide(
        plainTitle: 'Alertas de integridade ou formalidades do relatório UFDR',
        whyItMatters:
            'Foram detectadas falhas ou omissões nos metadados do relatório UFDR (como divergência de hash SHA-256, falha de integridade da extração, ausência de identificação do examinador ou varredura de malware não executada). Tais pontos impactam a auditabilidade e a rastreabilidade da prova digital.',
        expertChecks: const [
          'Validar o hash SHA-256 do pacote UFDR recebido contra o hash constante no termo de entrega ou laudo pericial.',
          'Inspecionar o atributo UFDIntegrity de cada extração e verificar a seção de Imagens e Metadados.',
          'Conferir se o laudo oficial identifica formalmente o perito responsável e a versão da ferramenta utilizada.',
        ],
        targetTab: 4,
        drillDownLabel: 'Inspecionar Imagens e Metadados',
      );

    default:
      return InconsistencyGuide(
        plainTitle: item.summary,
        whyItMatters: item.description,
        expertChecks: const [
          'Revisar as evidências anexadas na Análise Pericial.',
        ],
        targetTab: 0,
        drillDownLabel: 'Abrir na Análise Pericial',
      );
  }
}

/// Human-friendly Portuguese label for metadata alert codes.
String translateMetadataAlertCode(String code) {
  switch (code) {
    case 'CHECKSUM_MISMATCH':
      return 'Divergência de hash SHA-256';
    case 'EXTRACTION_INTEGRITY_FAILURE':
      return 'Falha de integridade da extração';
    case 'MISSING_EXAMINER':
      return 'Examinador não identificado';
    case 'MALWARE_SCAN_NOT_PERFORMED':
      return 'Varredura de malware não realizada';
    default:
      return code;
  }
}

/// Human-friendly Portuguese label for Cellebrite decoded model types.
String translateModelType(String modelType) {
  switch (modelType) {
    case 'Chat':
      return 'Conversas';
    case 'InstantMessage':
      return 'Mensagens instantâneas';
    case 'SMS':
      return 'Mensagens SMS';
    case 'MMS':
      return 'Mensagens MMS';
    case 'Call':
      return 'Chamadas';
    case 'Contact':
      return 'Contatos';
    case 'Note':
      return 'Notas';
    case 'Location':
      return 'Localizações (GPS)';
    case 'VisitedPage':
      return 'Histórico web';
    case 'WebBookmark':
      return 'Favoritos web';
    case 'SearchedItem':
      return 'Buscas realizadas';
    case 'Email':
      return 'E-mails';
    case 'Password':
      return 'Senhas salvas';
    case 'UserAccount':
      return 'Contas de usuário';
    case 'InstalledApplication':
      return 'Apps instalados';
    case 'DeviceEvent':
      return 'Eventos do sistema';
    case 'CalendarEntry':
      return 'Calendário';
    case 'WirelessNetwork':
      return 'Redes Wi-Fi';
    case 'Notification':
      return 'Notificações';
    case 'FileUpload':
      return 'Arquivos enviados';
    case 'Recording':
      return 'Gravações de áudio';
    default:
      return modelType;
  }
}

/// Primary device description extracted from extractions list.
String primaryDeviceSummary(CaseSummary summary) {
  if (summary.extractions.isEmpty) return '';
  final first = summary.extractions.first;
  if (first.fullName.trim().isNotEmpty) return first.fullName.trim();
  if (first.deviceName.trim().isNotEmpty) return first.deviceName.trim();
  if (first.name.trim().isNotEmpty) return first.name.trim();
  return '';
}

/// Generates a clean, formal Portuguese summary ready for a petition or technical request.
String buildPetitionSummary(CaseSummary summary) {
  final meta = summary.meta;
  final verdict = evaluateCaseVerdict(summary);
  final device = primaryDeviceSummary(summary);
  final cutoffLocal = formatLocalTimestamp(meta.cutoffUtc, meta.timezoneOffset);

  final buf = StringBuffer();
  buf.writeln('RELATÓRIO DE TRIAGEM — EXTRAÇÃO UFDR');
  buf.writeln('====================================');
  buf.writeln('Caso: ${meta.displayTitle}');
  if (meta.clientName.trim().isNotEmpty) {
    buf.writeln('Cliente / Parte: ${meta.clientName.trim()}');
  }
  if (device.isNotEmpty) {
    buf.writeln('Dispositivo: $device');
  }
  if (meta.examinerName.trim().isNotEmpty) {
    buf.writeln('Examinador (UFDR): ${meta.examinerName.trim()}');
  }
  buf.writeln(
      'Arquivo analisado: ${meta.xmlFilename} (${formatFileSize(meta.xmlSizeBytes)})');
  buf.writeln(
      'Data da apreensão (corte temporal): $cutoffLocal | UTC: ${meta.cutoffUtc}');
  buf.writeln('Resultado geral: ${verdict.badge} — ${verdict.headline}');
  buf.writeln('');

  if (summary.inconsistencies.isEmpty) {
    buf.writeln(
        'Nenhuma inconsistência automática foi detectada para os parâmetros informados.');
  } else {
    buf.writeln(
        'INCONSISTÊNCIAS DETECTADAS (${summary.inconsistencies.length}):');
    buf.writeln('');
    for (var i = 0; i < summary.inconsistencies.length; i++) {
      final inc = summary.inconsistencies[i];
      final guide = guideForInconsistency(inc);
      buf.writeln(
        '${i + 1}. [${inc.severityLabel.toUpperCase()}] ${guide.plainTitle} (${pluralize(inc.totalCount, 'ocorrência', 'ocorrências')})',
      );
      buf.writeln('   Resumo técnico: ${inc.summary}');
      buf.writeln('   Relevância: ${guide.whyItMatters}');
      if (inc.sampleEvidence.isNotEmpty) {
        buf.writeln('   Exemplos registrados:');
        for (final ev in inc.sampleEvidence.take(5)) {
          buf.writeln('   - ${_formatEvidenceLine(ev, meta.timezoneOffset)}');
        }
      }
      buf.writeln('');
    }
  }

  if (summary.importantDatabasesCount > 0) {
    buf.writeln(
      'OBSERVAÇÃO ADICIONAL: ${pluralize(summary.importantDatabasesCount, 'banco crítico do aparelho', 'bancos críticos do aparelho')} (mensageria, chamadas ou sistema) apresentou registro pós-apreensão.',
    );
    buf.writeln('');
  }

  buf.writeln(buildChainOfCustodyText(meta));
  return buf.toString().trim();
}

/// Generates a copyable text excerpt for a single inconsistency item.
String buildInconsistencyExcerpt(CaseSummary summary, InconsistencyItem inc) {
  final meta = summary.meta;
  final guide = guideForInconsistency(inc);
  final buf = StringBuffer();
  buf.writeln('[${inc.severityLabel.toUpperCase()}] ${guide.plainTitle}');
  buf.writeln(
      'Caso: ${meta.displayTitle} · Apreensão: ${formatLocalTimestamp(meta.cutoffUtc, meta.timezoneOffset)}');
  buf.writeln('Ocorrências: ${inc.totalCount}');
  buf.writeln('Resumo técnico: ${inc.summary}');
  buf.writeln('Relevância jurídica e pericial: ${guide.whyItMatters}');
  if (inc.sampleEvidence.isNotEmpty) {
    buf.writeln('Amostra de evidências:');
    for (final ev in inc.sampleEvidence.take(10)) {
      buf.writeln(' - ${_formatEvidenceLine(ev, meta.timezoneOffset)}');
    }
  }
  buf.writeln('SHA-256 do report.xml: ${meta.xmlSha256}');
  buf.writeln('Hash do resultado (SHA-256): ${meta.resultHash}');
  return buf.toString().trim();
}

/// Generates a Chain-of-Custody hash block.
String buildChainOfCustodyText(CaseMeta meta) {
  final buf = StringBuffer();
  buf.writeln('CADEIA DE CUSTÓDIA E INTEGRIDADE CRIPTOGRÁFICA');
  buf.writeln('----------------------------------------------');
  buf.writeln(
      'SHA-256 do report.xml:       ${meta.xmlSha256.isEmpty ? "—" : meta.xmlSha256}');
  buf.writeln(
      'SHA-256 do pacote UFDR:      ${meta.containerSha256.isEmpty ? "—" : meta.containerSha256}');
  buf.writeln(
      'Hash do resultado (SHA-256): ${meta.resultHash.isEmpty ? "—" : meta.resultHash}');
  buf.writeln(
      'Validação de checksum:       ${translateChecksumStatus(meta.checksumStatus)}');
  if (meta.checksumExpected.isNotEmpty) {
    buf.writeln('Checksum esperado:           ${meta.checksumExpected}');
  }
  if (meta.analysisTimestampUtc.isNotEmpty) {
    buf.writeln('Análise (UTC):               ${meta.analysisTimestampUtc}');
  }
  return buf.toString().trim();
}

String translateChecksumStatus(String status) {
  switch (status.toLowerCase()) {
    case 'match':
      return 'Verificado (hash confere)';
    case 'mismatch':
      return 'Divergência detectada (hash não confere)';
    case 'not_provided':
      return 'Não fornecido (hash calculado localmente)';
    default:
      return status.isEmpty ? 'Não informado' : status;
  }
}

String _formatEvidenceLine(dynamic ev, String tzOffset) {
  if (ev is Map<String, dynamic>) {
    if (ev.containsKey('file_name')) {
      final name = ev['file_name']?.toString() ?? 'arquivo';
      final path =
          (ev['logical_path'] ?? ev['physical_path'] ?? '').toString();
      final c = formatLocalTimestamp(
          ev['created_utc']?.toString() ?? '', tzOffset,
          includeSeconds: true);
      final m = formatLocalTimestamp(
          ev['modified_utc']?.toString() ?? '', tzOffset,
          includeSeconds: true);
      final delta = formatTimeInversionDelta(
        ev['created_utc']?.toString() ?? '',
        ev['modified_utc']?.toString() ?? '',
      );
      return '$name${path.isNotEmpty ? " ($path)" : ""} | Criação: $c | Modificação: $m${delta.isNotEmpty ? " [$delta]" : ""}';
    }
    final code = translateMetadataAlertCode(ev['code']?.toString() ?? 'Alerta');
    final detail = ev['detail']?.toString() ?? '';
    return '$code: $detail';
  }
  return ev.toString();
}
