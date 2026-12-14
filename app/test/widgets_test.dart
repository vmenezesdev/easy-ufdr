import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;
import 'package:ufdr_app/main.dart';
import 'package:ufdr_app/models/models.dart';
import 'package:ufdr_app/services/engine_runner.dart';
import 'package:ufdr_app/services/history_store.dart';
import 'package:ufdr_app/state/app_controller.dart';
import 'package:ufdr_app/ui/app_theme.dart';
import 'package:ufdr_app/ui/detailed_view.dart';
import 'package:ufdr_app/ui/progress_overlay.dart';
import 'package:ufdr_app/ui/report_screen.dart';
import 'package:ufdr_app/utils/forensic_helpers.dart';

void main() {
  testWidgets(
      'IntakeScreen shows Evidence -> Seizure Date flow and collapsible case/forensic options',
      (tester) async {
    tester.view.physicalSize = const Size(1440, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final tmpDir = Directory.systemTemp.createTempSync('ufdr_intake_simple_');
    addTearDown(() {
      if (tmpDir.existsSync()) tmpDir.deleteSync(recursive: true);
    });

    final xmlPath = p.join(tmpDir.path, 'report.xml');
    File(xmlPath).writeAsStringSync('<project id="1"></project>');

    final engineExe = p.normalize(
      p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
    );
    final ctrl = AppController(
      engineRunner: EngineRunner(binaryPath: engineExe),
      historyStore: HistoryStore(casesDir: tmpDir),
    );
    addTearDown(ctrl.dispose);

    await tester.pumpWidget(UfdrAnalyzerApp(controller: ctrl));

    // Initial clean M3 layout
    expect(find.text('EasyUFDR'), findsOneWidget);
    expect(find.text('Arquivo da extração'), findsOneWidget);
    expect(find.text('Data da apreensão'), findsOneWidget);
    expect(find.text('Selecionar arquivos'), findsOneWidget);
    expect(
      find.text('Selecione um arquivo acima para verificar'),
      findsOneWidget,
    );

    // Drop/add XML -> instant confirmation + primary CTA ready
    await tester.runAsync(() => ctrl.addInputPaths([xmlPath]));
    await tester.pumpAndSettle();

    expect(find.text('report.xml'), findsOneWidget);
    expect(find.text('Verificar inconsistências'), findsOneWidget);
    expect(
      find.text('Data e hora da apreensão (corte temporal)'),
      findsOneWidget,
    );

    // Expand case & forensic options
    await tester.tap(find.text('Dados do caso e opções periciais'));
    await tester.pumpAndSettle();

    expect(
      find.text('Indexar também registros anteriores à apreensão'),
      findsOneWidget,
    );

    // Dark theme toggle
    expect(ctrl.themeMode, ThemeMode.light);
    await tester.tap(find.byTooltip('Tema escuro'));
    await tester.pumpAndSettle();
    expect(ctrl.themeMode, ThemeMode.dark);
  });

  testWidgets('ProgressOverlay renders clear stages, percentage, and cancel action',
      (tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    var cancelled = false;
    await tester.pumpWidget(
      MaterialApp(
        theme: AppTheme.light(),
        home: Scaffold(
          body: ProgressOverlay(
            title: 'Analisando report.xml',
            progress: const ProgressEvent(
              stage: 'parse',
              pct: 62,
              bytesRead: 524288000,
              bytesTotal: 1048576000,
              filesSeen: 10000,
              filesKept: 250,
              modelsSeen: 50000,
              modelsKept: 1200,
              elapsedMs: 4200,
              message: 'Processando report.xml...',
            ),
            speedMBps: 245.5,
            onCancel: () => cancelled = true,
          ),
        ),
      ),
    );
    await tester.pump();

    expect(
      find.text('Etapa 3 de 4 · Analisando inconsistências no XML'),
      findsOneWidget,
    );
    expect(find.text('62%'), findsOneWidget);
    expect(find.textContaining('245.5 MB/s'), findsOneWidget);

    await tester.tap(find.text('Cancelar'));
    expect(cancelled, isTrue);
  });

  testWidgets(
      'ReportScreen shows Triagem verdict, consistency checks, hashes banner, and deep-links into Análise Pericial',
      (tester) async {
    tester.view.physicalSize = const Size(1440, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final tmpDir = Directory.systemTemp.createTempSync('ufdr_widget_');
    final engineExe = p.normalize(
      p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
    );
    final runner = EngineRunner(binaryPath: engineExe);

    final xmlPath = p.join(tmpDir.path, 'report.xml');
    File(xmlPath).writeAsStringSync('''<?xml version="1.0" encoding="utf-8"?>
<project id="w1" name="WidgetCase">
  <caseInformation><field name="Examiner Name">Perito Widget</field></caseInformation>
  <taggedFiles>
    <file fs="Data" fsid="1" path="/data/msgstore.db" size="2048">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-06-10T10:00:00Z"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T10:00:00Z"/>
      </accessInfo>
      <tags><tag>Databases</tag></tags>
    </file>
  </taggedFiles>
  <decodedData>
    <model type="Note" id="n1">
      <field name="Title"><value>Nota Secreta</value></field>
      <field name="Body"><value>Conteudo teste</value></field>
      <field name="Modification"><value formattedTimestamp="2025-06-06T12:00:00Z"/></field>
    </model>
  </decodedData>
</project>''');

    final dbPath = p.join(tmpDir.path, 'widget.ufdr.db');
    final ctrl = AppController(
      engineRunner: runner,
      historyStore: HistoryStore(casesDir: tmpDir),
    );
    await tester.runAsync(() async {
      await runner.analyze(AnalyzeRequest(
        inputPaths: [xmlPath],
        cutoff: '01/06/2025 00:00',
        timezone: 'UTC-3',
        caseLabel: 'Caso Widget UI',
        outPath: dbPath,
      ));
      await ctrl.openCaseDb(dbPath);
    });
    addTearDown(() async {
      await tester.runAsync(() async {
        await ctrl.closeActiveCase();
        ctrl.dispose();
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });
    });

    await tester.pumpWidget(
      MaterialApp(
        theme: AppTheme.light(),
        home: Scaffold(body: ReportScreen(controller: ctrl)),
      ),
    );
    await tester.pumpAndSettle();

    // 1. Verdict & Mode Switcher
    expect(find.text('Caso Widget UI'), findsWidgets);
    expect(find.text('Triagem'), findsOneWidget);
    expect(find.text('Análise Pericial'), findsOneWidget);
    expect(find.text('Inconsistência crítica'), findsOneWidget);
    expect(find.text('Copiar resumo para petição'), findsOneWidget);
    expect(find.text('Verificações de consistência'), findsOneWidget);
    expect(find.text('Inversão temporal (M < C)'), findsOneWidget);
    expect(find.textContaining('Perito Widget'), findsWidgets);

    // 2. Integrity / Hashes banner
    await tester.tap(find.text('Integridade'));
    await tester.pumpAndSettle();
    expect(find.text('SHA-256 do report.xml'), findsOneWidget);
    expect(find.text('Hash do resultado (SHA-256)'), findsOneWidget);

    // 3. Deep-link from Consistency check card directly into Análise Pericial Files tab filtered to M < C
    await tester.tap(find.text('Inversão temporal (M < C)'));
    await tester.pump();
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 250)),
    );
    await tester.pumpAndSettle();

    expect(ctrl.reportMode, ReportMode.detailed);
    expect(ctrl.detailedTabIndex, 2);
    expect(ctrl.detailedFilesPreset, FilesFilterPreset.manipulatedOnly);
    expect(find.textContaining('Inconsistências'), findsWidgets);
    expect(find.textContaining('Artefatos'), findsOneWidget);
    expect(find.textContaining('Arquivos'), findsWidgets);
    expect(find.textContaining('Bancos do Aparelho'), findsOneWidget);
    expect(find.text('Imagens e Metadados'), findsOneWidget);
    expect(find.text('Voltar à Triagem'), findsOneWidget);

    // 4. Return to Triagem
    await tester.tap(find.text('Voltar à Triagem'));
    await tester.pumpAndSettle();
    expect(ctrl.reportMode, ReportMode.executive);
  });

  test('Forensic helpers format local timestamps, deltas, pluralization, and petition summary',
      () {
    expect(
      formatLocalTimestamp('2025-06-10T10:00:00Z', 'UTC-3', includeSeconds: true),
      '10/06/2025 07:00:00 (UTC-3)',
    );
    expect(
      formatTimeInversionDelta('2025-06-10T10:00:00Z', '2025-06-05T10:00:00Z'),
      'Modificado 5d 0h antes da criação',
    );
    expect(pluralize(1, 'arquivo', 'arquivos'), '1 arquivo');
    expect(pluralize(3, 'arquivo', 'arquivos'), '3 arquivos');
    expect(translateModelType('Chat'), 'Conversas');
    expect(
      translateInconsistencyCategory('MODIFY_TIME_MANIPULATION'),
      'Inversão temporal (M < C)',
    );
    expect(translateChecksumStatus('mismatch'), contains('Divergência'));
  });

  test('PagedWindowCache enforces bounded 3-page window in memory', () async {
    var fetchCount = 0;
    final cache = PagedWindowCache<int>(
      pageSize: 10,
      maxPages: 3,
      fetcher: (limit, offset) async {
        fetchCount++;
        return PageResult<int>(
          items: List.generate(limit, (i) => offset + i),
          totalCount: 100,
          offset: offset,
          limit: limit,
        );
      },
    );

    await cache.loadInitial(() {});
    expect(cache.getItem(0, () {}), 0);

    cache.getItem(15, () {});
    cache.getItem(25, () {});
    cache.getItem(35, () {});
    await Future<void>.delayed(const Duration(milliseconds: 20));

    expect(fetchCount, 4);
    expect(cache.getItem(35, () {}), 35);
    expect(cache.getItem(0, () {}), isNull);
  });

  testWidgets(
      'Adaptive layout renders without overflow across compact (390px), medium (760px), and ultrawide (1680px) viewports',
      (tester) async {
    final tmpDir = Directory.systemTemp.createTempSync('ufdr_adaptive_');
    final engineExe = p.normalize(
      p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
    );
    final runner = EngineRunner(binaryPath: engineExe);

    final xmlPath = p.join(tmpDir.path, 'report.xml');
    File(xmlPath).writeAsStringSync('''<?xml version="1.0" encoding="utf-8"?>
<project id="a1" name="AdaptiveCase">
  <caseInformation><field name="Examiner Name">Perito Adaptive</field></caseInformation>
  <taggedFiles>
    <file fs="Data" fsid="1" path="/data/msgstore.db" size="2048">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-06-10T10:00:00Z"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T10:00:00Z"/>
      </accessInfo>
      <tags><tag>Databases</tag></tags>
    </file>
  </taggedFiles>
  <decodedData>
    <model type="Note" id="n1">
      <field name="Title"><value>Nota Adaptativa</value></field>
      <field name="Body"><value>Conteudo teste</value></field>
      <field name="Modification"><value formattedTimestamp="2025-06-06T12:00:00Z"/></field>
    </model>
  </decodedData>
</project>''');

    final dbPath = p.join(tmpDir.path, 'adaptive.ufdr.db');
    final ctrl = AppController(
      engineRunner: runner,
      historyStore: HistoryStore(casesDir: tmpDir),
    );
    await tester.runAsync(() async {
      await runner.analyze(AnalyzeRequest(
        inputPaths: [xmlPath],
        cutoff: '01/06/2025 00:00',
        timezone: 'UTC-3',
        caseLabel: 'Caso Adaptive',
        outPath: dbPath,
      ));
      await ctrl.refreshRecentCases();
    });
    addTearDown(() async {
      await tester.runAsync(() async {
        await ctrl.closeActiveCase();
        ctrl.dispose();
        if (tmpDir.existsSync()) {
          tmpDir.deleteSync(recursive: true);
        }
      });
    });

    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    for (final size in const [
      Size(390, 844),
      Size(760, 900),
      Size(1680, 1050),
    ]) {
      tester.view.physicalSize = size;
      await tester.runAsync(() => ctrl.goToIntake());
      await tester.pumpWidget(UfdrAnalyzerApp(controller: ctrl));
      await tester.pumpAndSettle();

      expect(find.text('EasyUFDR'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Open report & verify Triagem + Hashes banner at this viewport
      await tester.runAsync(() => ctrl.openCaseDb(dbPath));
      await tester.pumpAndSettle();

      expect(find.text('Triagem'), findsOneWidget);
      expect(find.text('Análise Pericial'), findsOneWidget);
      expect(tester.takeException(), isNull);

      // Switch to Análise Pericial and walk all 5 tabs cleanly
      ctrl.setReportMode(ReportMode.detailed, tabIndex: 0);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);

      for (var tab = 1; tab <= 4; tab++) {
        ctrl.setDetailedTabIndex(tab);
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 150)),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      }
    }

    // Verify compact adaptive inspector bottom sheet on 390px in Artefatos tab
    ctrl.setReportMode(ReportMode.executive);
    await tester.pumpAndSettle();
    tester.view.physicalSize = const Size(390, 844);
    ctrl.setReportMode(ReportMode.detailed, tabIndex: 1);
    await tester.pump();
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 200)),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Nota Adaptativa'));
    await tester.pump();
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 200)),
    );
    await tester.pumpAndSettle();

    expect(find.text('Dados brutos (JSON)'), findsOneWidget);
    expect(tester.takeException(), isNull);

    // Verify ProgressOverlay renders cleanly at 390px compact width without overflow
    await tester.pumpWidget(
      MaterialApp(
        theme: AppTheme.dark(),
        home: Scaffold(
          body: ProgressOverlay(
            title: 'Analisando report.xml',
            progress: const ProgressEvent(
              stage: 'hash_container',
              pct: 40,
              bytesRead: 104857600,
              bytesTotal: 262144000,
              filesSeen: 500,
              filesKept: 25,
              modelsSeen: 1000,
              modelsKept: 50,
              elapsedMs: 1800,
              message: 'Calculando SHA-256...',
            ),
            speedMBps: 120.0,
            onCancel: () {},
          ),
        ),
      ),
    );
    await tester.pump();
    expect(find.text('40%'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  testWidgets(
      'Desktop panes support collapsing right verification panel and Material 3 NavigationRail cleanly',
      (tester) async {
    tester.view.physicalSize = const Size(1440, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final tmpDir = Directory.systemTemp.createTempSync('ufdr_desktop_panes_');
    final engineExe = p.normalize(
      p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
    );
    final runner = EngineRunner(binaryPath: engineExe);

    final xmlPath = p.join(tmpDir.path, 'report.xml');
    File(xmlPath).writeAsStringSync('''<?xml version="1.0" encoding="utf-8"?>
<project id="p1" name="DesktopPanesCase">
  <caseInformation><field name="Examiner Name">Perito Desktop</field></caseInformation>
  <taggedFiles>
    <file fs="Data" fsid="1" path="/data/msgstore.db" size="2048">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-06-10T10:00:00Z"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T10:00:00Z"/>
      </accessInfo>
      <tags><tag>Databases</tag></tags>
    </file>
  </taggedFiles>
</project>''');

    final dbPath = p.join(tmpDir.path, 'panes.ufdr.db');
    final ctrl = AppController(
      engineRunner: runner,
      historyStore: HistoryStore(casesDir: tmpDir),
    );
    await tester.runAsync(() async {
      await runner.analyze(AnalyzeRequest(
        inputPaths: [xmlPath],
        cutoff: '01/06/2025 00:00',
        timezone: 'UTC-3',
        caseLabel: 'Caso Panes',
        outPath: dbPath,
      ));
      await ctrl.openCaseDb(dbPath);
    });
    addTearDown(() async {
      await tester.runAsync(() async {
        await ctrl.closeActiveCase();
        ctrl.dispose();
        if (tmpDir.existsSync()) tmpDir.deleteSync(recursive: true);
      });
    });

    await tester.pumpWidget(UfdrAnalyzerApp(controller: ctrl));
    await tester.pumpAndSettle();

    // Collapse & restore ExecutiveView right verification pane
    expect(find.byTooltip('Recolher painel lateral'), findsOneWidget);
    await tester.tap(find.byTooltip('Recolher painel lateral'));
    await tester.pumpAndSettle();
    expect(find.text('Mostrar verificações'), findsOneWidget);

    await tester.tap(find.text('Mostrar verificações'));
    await tester.pumpAndSettle();
    expect(find.byTooltip('Recolher painel lateral'), findsOneWidget);

    // Switch to Análise Pericial -> native Material 3 NavigationRail collapses & expands cleanly
    ctrl.setReportMode(ReportMode.detailed, tabIndex: 0);
    await tester.pumpAndSettle();
    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byTooltip('Recolher navegação'), findsOneWidget);

    await tester.tap(find.byTooltip('Recolher navegação'));
    await tester.pumpAndSettle();
    expect(find.byTooltip('Expandir navegação'), findsOneWidget);

    await tester.tap(find.byTooltip('Expandir navegação'));
    await tester.pumpAndSettle();
    expect(find.byTooltip('Recolher navegação'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
