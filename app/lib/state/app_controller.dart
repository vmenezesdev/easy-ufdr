import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;
import 'package:url_launcher/url_launcher.dart';

import '../models/models.dart';
import '../services/case_db.dart';
import '../services/engine_runner.dart';
import '../services/history_store.dart';
import '../utils/forensic_helpers.dart';

enum AppView { intake, report }

enum ReportMode { executive, detailed }

class AppController extends ChangeNotifier {
  final EngineRunner engineRunner;
  final HistoryStore historyStore;

  EngineVersionInfo? engineVersion;
  String? engineInitError;

  ThemeMode themeMode = ThemeMode.light;
  AppView currentView = AppView.intake;
  ReportMode reportMode = ReportMode.executive;
  int detailedTabIndex = 0;
  FilesFilterPreset detailedFilesPreset = FilesFilterPreset.allAfterCutoff;
  int detailedFilesPresetRevision = 0;

  // Recent cases preview for instant 1-click access on IntakeScreen
  List<HistoryEntry> recentCases = const [];
  bool isLoadingRecentCases = false;

  // Intake state
  List<String> selectedInputPaths = const [];
  InspectResult? inspectResult;
  InspectCandidate? selectedCandidate;
  String? selectedChecksumPath;
  bool isInspecting = false;
  String? intakeError;

  // Analysis / Export progress state
  bool isRunningTask = false;
  String taskTitle = '';
  ProgressEvent? lastProgress;
  double currentSpeedMBps = 0.0;
  int _prevBytes = 0;
  int _prevElapsedMs = 0;

  // Active case state
  CaseDbClient? _dbClient;
  CaseSummary? activeSummary;
  String? lastNotification;
  bool lastNotificationIsError = false;

  AppController({
    EngineRunner? engineRunner,
    HistoryStore? historyStore,
  })  : engineRunner = engineRunner ?? EngineRunner(),
        historyStore = historyStore ?? HistoryStore();

  CaseDbClient? get dbClient => _dbClient;

  Future<void> initialize() async {
    try {
      engineVersion = await engineRunner.version();
      engineInitError = null;
    } catch (e) {
      engineInitError = e.toString();
    }
    notifyListeners();
    await refreshRecentCases();
  }

  Future<void> refreshRecentCases() async {
    isLoadingRecentCases = true;
    notifyListeners();
    try {
      recentCases = await historyStore.listCases();
    } catch (_) {
      recentCases = const [];
    } finally {
      isLoadingRecentCases = false;
      notifyListeners();
    }
  }

  void clearNotification() {
    lastNotification = null;
    lastNotificationIsError = false;
    notifyListeners();
  }

  void _notify(String message, {bool isError = false}) {
    lastNotification = message;
    lastNotificationIsError = isError;
    notifyListeners();
  }

  Future<void> goToIntake() async {
    currentView = AppView.intake;
    notifyListeners();
    await refreshRecentCases();
  }

  void toggleThemeMode() {
    themeMode =
        themeMode == ThemeMode.dark ? ThemeMode.light : ThemeMode.dark;
    notifyListeners();
  }

  void setReportMode(
    ReportMode mode, {
    int? tabIndex,
    FilesFilterPreset? filesPreset,
  }) {
    var changed = false;
    if (tabIndex != null) {
      final clamped = tabIndex.clamp(0, 4);
      if (detailedTabIndex != clamped) {
        detailedTabIndex = clamped;
        changed = true;
      }
    }
    if (filesPreset != null) {
      detailedFilesPreset = filesPreset;
      detailedFilesPresetRevision++;
      changed = true;
    }
    if (reportMode != mode) {
      reportMode = mode;
      changed = true;
    }
    if (changed) notifyListeners();
  }

  void setDetailedTabIndex(int index) {
    final clamped = index.clamp(0, 4);
    if (detailedTabIndex == clamped) return;
    detailedTabIndex = clamped;
    notifyListeners();
  }

  void selectCandidate(InspectCandidate candidate) {
    selectedCandidate = candidate;
    notifyListeners();
  }

  void selectChecksumPath(String? path) {
    selectedChecksumPath = path;
    notifyListeners();
  }

  void clearIntake() {
    selectedInputPaths = const [];
    inspectResult = null;
    selectedCandidate = null;
    selectedChecksumPath = null;
    intakeError = null;
    notifyListeners();
  }

  /// Handles dropped or picked files (.ufdr/.zip/.z01/.xml/.sha256/.ufdr.db).
  Future<void> addInputPaths(List<String> paths, {bool replace = false}) async {
    if (paths.isEmpty) return;

    // Direct .ufdr.db open shortcut when user drops/picks only a saved case DB
    if (paths.length == 1 && paths.first.toLowerCase().endsWith('.ufdr.db')) {
      await openCaseDb(paths.first);
      return;
    }

    final merged = replace
        ? <String>[...paths]
        : <String>{...selectedInputPaths, ...paths}.toList();
    selectedInputPaths = merged;
    intakeError = null;
    isInspecting = true;
    notifyListeners();

    try {
      final result = await engineRunner.inspect(merged);
      inspectResult = result;

      // Auto-open if the only recognized file is an existing .ufdr.db
      if (result.candidates.isEmpty && result.existingDbs.length == 1) {
        isInspecting = false;
        notifyListeners();
        await openCaseDb(result.existingDbs.first);
        return;
      }

      // Auto-select unique report.xml or first candidate
      final primaryReports =
          result.candidates.where((c) => c.isPrimaryReport).toList();
      if (primaryReports.length == 1) {
        selectedCandidate = primaryReports.first;
      } else if (result.candidates.isNotEmpty) {
        selectedCandidate = result.candidates.first;
      } else {
        selectedCandidate = null;
      }

      if (result.checksumFiles.isNotEmpty) {
        selectedChecksumPath ??= result.checksumFiles.first;
      }
    } catch (e) {
      intakeError = e is EngineException ? e.message : e.toString();
    } finally {
      isInspecting = false;
      notifyListeners();
    }
  }

  Future<void> startAnalysis({
    required String cutoff,
    required String timezone,
    required String clientName,
    required String caseLabel,
    required bool allTimestamps,
  }) async {
    final cand = selectedCandidate;
    if (cand == null) {
      intakeError = 'Selecione um arquivo report.xml / UFDR válido antes de iniciar.';
      notifyListeners();
      return;
    }

    intakeError = null;
    isRunningTask = true;
    taskTitle = 'Analisando ${cand.label}';
    lastProgress = const ProgressEvent(
      stage: 'open',
      pct: 0,
      message: 'Iniciando motor forense...',
    );
    currentSpeedMBps = 0;
    _prevBytes = 0;
    _prevElapsedMs = 0;
    notifyListeners();

    try {
      final outPath = await historyStore.generateCaseDbPath(
        caseLabel,
        cand.filename,
      );

      final req = AnalyzeRequest(
        inputPaths: cand.containerPaths,
        entryPath: cand.entryPath,
        cutoff: cutoff,
        timezone: timezone,
        allTimestamps: allTimestamps,
        checksumPath: selectedChecksumPath,
        clientName: clientName,
        caseLabel: caseLabel,
        outPath: outPath,
      );

      final producedDb = await engineRunner.analyze(
        req,
        onProgress: _handleProgressEvent,
      );

      isRunningTask = false;
      notifyListeners();

      await openCaseDb(producedDb);
      await refreshRecentCases();
      _notify('Análise concluída e salva em ${p.basename(producedDb)}');
    } on EngineException catch (e) {
      isRunningTask = false;
      if (e.isCancelled) {
        _notify('Análise cancelada pelo usuário.');
      } else {
        intakeError = e.message;
        _notify('Erro na análise: ${e.message}', isError: true);
      }
      notifyListeners();
    } catch (e) {
      isRunningTask = false;
      intakeError = e.toString();
      _notify('Erro inesperado: $e', isError: true);
      notifyListeners();
    }
  }

  void _handleProgressEvent(ProgressEvent ev) {
    lastProgress = ev;
    if (ev.stage == 'parse' || ev.stage == 'hash_container') {
      final dtMs = ev.elapsedMs - _prevElapsedMs;
      final dBytes = ev.bytesRead - _prevBytes;
      if (dtMs >= 100 && dBytes >= 0) {
        currentSpeedMBps = (dBytes / (1024 * 1024)) / (dtMs / 1000.0);
        _prevBytes = ev.bytesRead;
        _prevElapsedMs = ev.elapsedMs;
      } else if (ev.elapsedMs > 0 && _prevBytes == 0 && ev.bytesRead > 0) {
        currentSpeedMBps = (ev.bytesRead / (1024 * 1024)) / (ev.elapsedMs / 1000.0);
        _prevBytes = ev.bytesRead;
        _prevElapsedMs = ev.elapsedMs;
      }
    } else if (ev.stage == 'open') {
      _prevBytes = 0;
      _prevElapsedMs = ev.elapsedMs;
      currentSpeedMBps = 0;
    }
    notifyListeners();
  }

  void cancelActiveTask() {
    engineRunner.cancelActive();
  }

  Future<void> openCaseDb(String dbPath) async {
    try {
      await _dbClient?.close();
      _dbClient = null;
      final client = await CaseDbClient.open(dbPath);
      final summary = await client.loadSummary();
      _dbClient = client;
      activeSummary = summary;
      currentView = AppView.report;
      reportMode = ReportMode.executive;
      detailedTabIndex = 0;
      detailedFilesPreset = FilesFilterPreset.allAfterCutoff;
      notifyListeners();
    } catch (e) {
      _notify('Erro ao abrir caso (.ufdr.db): $e', isError: true);
    }
  }

  Future<void> exportCase({
    required String format,
    required String outPath,
    int htmlMaxRows = 500,
  }) async {
    final summary = activeSummary;
    if (summary == null) return;

    isRunningTask = true;
    taskTitle = 'Exportando ${format.toUpperCase()}...';
    lastProgress = ProgressEvent(
      stage: 'open',
      pct: 10,
      message: 'Gerando arquivo ${p.basename(outPath)}...',
    );
    currentSpeedMBps = 0;
    notifyListeners();

    try {
      await engineRunner.exportReport(
        dbPath: summary.dbPath,
        format: format,
        outPath: outPath,
        htmlMaxRows: htmlMaxRows,
        onProgress: (ev) {
          lastProgress = ev;
          notifyListeners();
        },
      );
      _notify('Exportação concluída: $outPath');
    } on EngineException catch (e) {
      if (!e.isCancelled) {
        _notify('Erro na exportação: ${e.message}', isError: true);
      }
    } catch (e) {
      _notify('Erro na exportação: $e', isError: true);
    } finally {
      isRunningTask = false;
      notifyListeners();
    }
  }

  /// Generates a temporary HTML report and opens it in the default browser for vector printing/PDF.
  Future<void> printOrSavePdf() async {
    final summary = activeSummary;
    if (summary == null) return;
    final tmpPath = p.join(
      Directory.systemTemp.path,
      'ufdr_print_${DateTime.now().millisecondsSinceEpoch}.html',
    );
    await exportCase(format: 'html', outPath: tmpPath, htmlMaxRows: 500);
    if (await File(tmpPath).exists()) {
      final uri = Uri.file(tmpPath);
      await launchUrl(uri);
    }
  }

  /// Copies the portable `.ufdr.db` to a user-chosen destination path.
  Future<void> saveCopyOfCaseDb(String destPath) async {
    final summary = activeSummary;
    if (summary == null) return;
    try {
      await File(summary.dbPath).copy(destPath);
      _notify('Cópia do caso (.ufdr.db) salva em $destPath');
    } catch (e) {
      _notify('Erro ao salvar cópia do caso (.ufdr.db): $e', isError: true);
    }
  }

  Future<void> closeActiveCase() async {
    await _dbClient?.close();
    _dbClient = null;
    activeSummary = null;
  }

  @override
  void dispose() {
    _dbClient?.close();
    super.dispose();
  }
}
