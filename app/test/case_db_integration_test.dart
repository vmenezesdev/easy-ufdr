import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:ufdr_app/models/models.dart';
import 'package:ufdr_app/services/case_db.dart';
import 'package:ufdr_app/services/engine_runner.dart';
import 'package:ufdr_app/services/history_store.dart';

void main() {
  late Directory tmpDir;
  late String dbPath;
  late EngineRunner runner;

  setUpAll(() async {
    tmpDir = await Directory.systemTemp.createTemp('ufdr_app_int_');
    final engineExe = p.normalize(
      p.join(Directory.current.path, '..', 'engine', 'ufdr-engine.exe'),
    );
    expect(File(engineExe).existsSync(), isTrue,
        reason: 'ufdr-engine.exe must exist for integration test');
    runner = EngineRunner(binaryPath: engineExe);

    // Build a realistic Cellebrite report.xml fixture
    final buf = StringBuffer()
      ..writeln('<?xml version="1.0" encoding="utf-8"?>')
      ..writeln('<project id="int-1" name="Integração Flutter" reportVersion="7.65">')
      ..writeln('<caseInformation><field name="Examiner Name">Perito Integração</field><field name="Case Number">2025/INT</field></caseInformation>')
      ..writeln('<metadata section="Extraction Data" sourceExtraction="0"><extractionInfo id="0" name="FFS" type="FileSystem" deviceName="iPhone 15"/><item name="UFDIntegrity">Pass</item></metadata>')
      ..writeln('<images><image key="img-0" path="dump/data.tar" size="2048" type="TAR" sha256="1234abcd"/></images>')
      ..writeln('<MalwareScanner ScanPerformed="Yes"/>')
      ..writeln('<taggedFiles extractionId="0">')
      ..writeln('''
        <file fs="Data" fsid="1" path="/data/data/com.whatsapp/databases/msgstore.db" size="4096">
          <accessInfo>
            <timestamp name="CreationTime" formattedTimestamp="2025-06-10T10:00:00Z"/>
            <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T10:00:00Z"/>
          </accessInfo>
          <tags><tag>Databases</tag></tags>
        </file>
      ''');
    for (var i = 0; i < 25; i++) {
      buf.writeln('''
        <file fs="Data" fsid="f$i" path="/var/docs/doc_$i.pdf" size="${1024 + i}">
          <accessInfo>
            <timestamp name="CreationTime" formattedTimestamp="2025-05-01T10:00:00Z"/>
            <timestamp name="ModifyTime" formattedTimestamp="2025-06-02T10:00:00Z"/>
          </accessInfo>
          <tags><tag>Documents</tag></tags>
        </file>
      ''');
    }
    buf.writeln('</taggedFiles><decodedData extractionId="0">');
    for (var i = 0; i < 30; i++) {
      final body = i == 15
          ? 'Relatório confidencial da Operação Relâmpago'
          : 'Mensagem comum numero $i';
      buf.writeln('''
        <model type="InstantMessage" id="im-$i">
          <field name="TimeStamp"><value formattedTimestamp="2025-06-03T12:${(i % 60).toString().padLeft(2, '0')}:00Z"/></field>
          <field name="SourceApplication"><value>WhatsApp</value></field>
          <field name="From"><value>Alice</value></field>
          <multiField name="To"><value>Bob</value></multiField>
          <field name="Body"><value>$body</value></field>
        </model>
      ''');
    }
    buf.writeln('''
      <model type="Password" id="pw-1">
        <field name="Label"><value>WifiLab</value></field>
        <field name="Source"><value>Keychain</value></field>
        <field name="Data"><value>c2VuaGExMjM=</value></field>
      </model>
    ''');
    buf.writeln('</decodedData></project>');

    final xmlPath = p.join(tmpDir.path, 'report.xml');
    await File(xmlPath).writeAsString(buf.toString());

    dbPath = p.join(tmpDir.path, '20250601_caso_teste.ufdr.db');
    final progressStages = <String>[];
    final produced = await runner.analyze(
      AnalyzeRequest(
        inputPaths: [xmlPath],
        cutoff: '2025-06-01T00:00',
        timezone: 'UTC-3',
        clientName: 'Cliente Int',
        caseLabel: 'Caso Integração',
        outPath: dbPath,
      ),
      onProgress: (ev) => progressStages.add(ev.stage),
    );

    expect(produced, dbPath);
    expect(File(dbPath).existsSync(), isTrue);
    expect(progressStages, containsAll(['open', 'parse', 'index', 'done']));
  });

  tearDownAll(() async {
    if (await tmpDir.exists()) {
      await tmpDir.delete(recursive: true);
    }
  });

  test('CaseDbClient Isolate queries summary, pagination, FTS5, detail, files, mobile DBs, and images', () async {
    final db = await CaseDbClient.open(dbPath);
    try {
      // 1. Summary
      final summary = await db.loadSummary();
      expect(summary.meta.caseLabel, 'Caso Integração');
      expect(summary.meta.examinerName, 'Perito Integração');
      expect(summary.extractions.length, 1);
      expect(summary.inconsistencies.length, greaterThanOrEqualTo(2));
      expect(summary.modelCounts['InstantMessage'], 30);
      expect(summary.modelCounts['Password'], 1);
      expect(summary.filesAfterCutoffCount, 26);
      expect(summary.manipulatedFilesCount, 1);
      expect(summary.importantDatabasesCount, 1);

      // 2. Pagination on InstantMessage
      final page1 = await db.queryArtifacts(
        modelType: 'InstantMessage',
        limit: 10,
        offset: 0,
      );
      final page2 = await db.queryArtifacts(
        modelType: 'InstantMessage',
        limit: 10,
        offset: 10,
      );
      expect(page1.totalCount, 30);
      expect(page1.items.length, 10);
      expect(page2.items.length, 10);
      expect(page1.items.first.id, isNot(equals(page2.items.first.id)));

      // 3. FTS5 diacritic-insensitive search ("operacao" matches "Operação")
      final searchRes = await db.queryArtifacts(
        modelType: 'InstantMessage',
        searchQuery: 'operacao relampago',
      );
      expect(searchRes.totalCount, 1);
      expect(searchRes.items.single.subtitle, contains('Relâmpago'));

      // 4. Detail inspector loads payload_json for single artifact
      final pwPage = await db.queryArtifacts(modelType: 'Password');
      final pwDetail = await db.getArtifactDetail(pwPage.items.single.id);
      expect(pwDetail, isNotNull);
      expect(pwDetail!.payload['decode_ok'], isTrue);
      expect(pwDetail.payload['decoded_password'], 'senha123');

      // 5. Files filters: manipulated only, tag filter, search filter
      final manip = await db.queryFiles(onlyManipulated: true);
      expect(manip.totalCount, 1);
      expect(manip.items.single.fileName, 'msgstore.db');
      expect(manip.items.single.isAfterCutoff, isTrue);
      expect(manip.items.single.isTimestampManipulated, isTrue);

      final docs = await db.queryFiles(tag: 'Documents', onlyAfterCutoff: true, limit: 10);
      expect(docs.totalCount, 25);
      expect(docs.items.length, 10);

      final searchFile = await db.queryFiles(search: 'doc_12');
      expect(searchFile.totalCount, 1);

      // 6. Important mobile databases
      final mobileDbs = await db.queryImportantDatabases();
      expect(mobileDbs.totalCount, 1);
      expect(mobileDbs.items.single.fileName, 'msgstore.db');
      expect(mobileDbs.items.single.importantDbDesc, contains('WhatsApp'));

      // 7. Images
      final images = await db.queryImages();
      expect(images.length, 1);
      expect(images.single.imageKey, 'img-0');
    } finally {
      await db.close();
    }
  });

  test('HistoryStore lists saved .ufdr.db files using only case_meta', () async {
    final store = HistoryStore(casesDir: tmpDir);
    final entries = await store.listCases();
    expect(entries.length, 1);
    expect(entries.single.meta.caseLabel, 'Caso Integração');
    expect(entries.single.dbPath, dbPath);
  });
}
