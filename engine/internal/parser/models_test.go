package parser

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"ufdr-analyzer/engine/internal/forensics"
	"ufdr-analyzer/engine/internal/store"
)

func TestAll28ModelsAndForensicEdgeCases(t *testing.T) {
	loc, _, err := forensics.ParseTimezone("UTC-3")
	if err != nil {
		t.Fatal(err)
	}
	cutoffEpoch, _, err := forensics.ParseCutoff("2025-06-01T00:00", loc) // 2025-06-01T03:00:00Z
	if err != nil {
		t.Fatal(err)
	}

	validPassB64 := base64.StdEncoding.EncodeToString([]byte("S3cr3t!Pass"))
	invalidUTF8B64 := base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd})

	xmlDoc := `<?xml version="1.0" encoding="utf-8"?>
<project id="proj-1" name="Caso Teste" reportVersion="7.65.0">
  <caseInformation>
    <field name="Examiner Name">Perito Silva</field>
    <field name="Case Number">IPL-2025-001</field>
    <field name="Case Name">Operação Relâmpago</field>
    <field name="Location">São Paulo</field>
    <field name="Evidence Number">EV-99</field>
  </caseInformation>
  <metadata section="Extraction Data" sourceExtraction="0">
    <extractionInfo id="0" name="Full File System" type="FileSystem" deviceName="iPhone 14" fullName="Apple iPhone 14 Pro" index="1"/>
    <item name="IMEI">111111111111111</item>
    <item name="IMEI">222222222222222</item>
    <item name="UFDIntegrity">Pass</item>
  </metadata>
  <images>
    <image key="img-1" path="dump/user.tar" size="1048576" type="TAR" sha256="abcdef0123456789" extractionId="0"/>
  </images>
  <MalwareScanner ScanPerformed="Yes"/>

  <taggedFiles extractionId="0">
    <!-- File 1: BOTH after cutoff AND manipulated (mod < create) -> must set BOTH flags! -->
    <file fs="Data" fsid="101" path="/data/data/com.whatsapp/databases/msgstore.db" size="8192">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-06-10T10:00:00-03:00">raw</timestamp>
        <timestamp name="ModifyTime" formattedTimestamp="2025-06-05T08:00:00-03:00">raw</timestamp>
      </accessInfo>
      <metadata section="File">
        <item name="Local Path">files/Database/msgstore.db</item>
        <item name="MD5">deadbeef</item>
      </metadata>
      <tags><tag>Databases</tag></tags>
    </file>
    <!-- File 2: Before cutoff and NOT manipulated -> should be discarded -->
    <file fs="Data" fsid="102" path="/var/old.txt" size="100">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-01-01T10:00:00-03:00"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-01-02T10:00:00-03:00"/>
      </accessInfo>
    </file>
    <!-- File 3: Before cutoff BUT manipulated (mod < create) -> kept with is_after_cutoff=0, is_timestamp_manipulated=1 -->
    <file fs="Data" fsid="103" path="/var/manip_old.txt" size="256">
      <accessInfo>
        <timestamp name="CreationTime" formattedTimestamp="2025-03-10T10:00:00-03:00"/>
        <timestamp name="ModifyTime" formattedTimestamp="2025-03-01T10:00:00-03:00"/>
      </accessInfo>
    </file>
  </taggedFiles>

  <decodedData extractionId="0">
    <!-- Unsupported model must be skipped -->
    <model type="UnsupportedFakeModel" id="skip-1">
      <field name="Foo"><value>Bar</value></field>
    </model>

    <!-- 1. AppsUsageLog (after cutoff) -->
    <model type="AppsUsageLog" id="m-1" deleted_state="Intact" decoding_confidence="High" isrelated="false" source_index="1">
      <field name="StartTime"><value formattedTimestamp="2025-06-02T10:00:00-03:00"/></field>
      <field name="Identifier"><value>com.whatsapp</value></field>
      <field name="Action"><value>Launch</value></field>
      <field name="UserMapping"><value>user0</value></field>
      <field name="Source"><value>KnowledgeC</value></field>
      <field name="ServiceIdentifier"><value>svc-1</value></field>
      <field name="ArtifactFamily"><value>AppUsage</value></field>
      <multiModelField name="AdditionalInfo">
        <model type="KeyValueModel" id="kv-1"><field name="Key"><value>Screen</value></field><field name="Value"><value>On</value></field></model>
      </multiModelField>
    </model>
    <!-- AppsUsageLog before cutoff -> discarded -->
    <model type="AppsUsageLog" id="m-1-old">
      <field name="StartTime"><value formattedTimestamp="2025-05-01T10:00:00-03:00"/></field>
      <field name="Identifier"><value>com.old</value></field>
    </model>
    <!-- AppsUsageLog without valid timestamp -> kept with has_valid_timestamp=0 -->
    <model type="AppsUsageLog" id="m-1-nots">
      <field name="Identifier"><value>com.notimestamp</value></field>
    </model>

    <!-- 2. Call (WhatsApp Business fallback + WhatsApp fallback) -->
    <model type="Call" id="m-2">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T11:00:00-03:00"/></field>
      <field name="Direction"><value>Incoming</value></field>
      <field name="Status"><value>Answered</value></field>
      <field name="Duration"><value>00:02:15</value></field>
      <field name="Source"><value>net.whatsapp.WhatsAppSMB</value></field>
      <multiModelField name="Parties">
        <model type="Party"><field name="Identifier"><value>+5511999990000</value></field><field name="Name"><value>Alice</value></field><field name="Role"><value>From</value></field></model>
      </multiModelField>
    </model>
    <model type="Call" id="m-2b">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T11:05:00-03:00"/></field>
      <field name="Direction"><value>Outgoing</value></field>
      <field name="Source"><value>net.whatsapp.WhatsApp</value></field>
    </model>

    <!-- 3. Chat -->
    <model type="Chat" id="m-3">
      <field name="Name"><value>Grupo Operação</value></field>
      <field name="StartTime"><value formattedTimestamp="2025-06-01T09:00:00-03:00"/></field>
      <field name="LastActivity"><value formattedTimestamp="2025-06-03T15:00:00-03:00"/></field>
      <field name="Account"><value>+5511888887777</value></field>
      <multiField name="Photos"><value>Photo: grp.jpg</value></multiField>
      <multiModelField name="Participants">
        <model type="Party"><field name="Name"><value>Bob</value></field><field name="Identifier"><value>+55111</value></field></model>
      </multiModelField>
      <multiModelField name="Messages">
        <model type="InstantMessage" id="msg-1">
          <modelField name="From"><model type="Party"><field name="Name"><value>Bob</value></field></model></modelField>
          <multiModelField name="To"><model type="Party"><field name="Name"><value>Alice</value></field></model></multiModelField>
          <field name="Body"><value>Documento enviado com sucesso</value></field>
          <field name="TimeStamp"><value formattedTimestamp="2025-06-03T15:00:00-03:00"/></field>
          <multiModelField name="Attachments">
            <model type="Attachment"><field name="Filename"><value>planilha.xlsx</value></field></model>
          </multiModelField>
          <multiModelField name="MessageExtraData">
            <model type="KeyValueModel"><field name="Key"><value>Forwarded</value></field><field name="Value"><value>true</value></field></model>
          </multiModelField>
        </model>
      </multiModelField>
    </model>

    <!-- 4. Cookie -->
    <model type="Cookie" id="m-4" labels="AuthCookie">
      <field name="Domain"><value>.example.com</value></field>
      <field name="Name"><value>session_id</value></field>
      <field name="Value"><value>xyz123</value></field>
      <field name="Path"><value>/</value></field>
      <field name="LastAccessTime"><value formattedTimestamp="2025-06-02T12:00:00-03:00"/></field>
      <field name="RelatedApplication"><value>Safari</value></field>
    </model>

    <!-- 5. DeviceConnectivity -->
    <model type="DeviceConnectivity" id="m-5">
      <field name="StartTime"><value formattedTimestamp="2025-06-02T13:00:00-03:00"/></field>
      <field name="DeviceName"><value>CarPlay BT</value></field>
      <field name="ConnectivityMethod"><value>Bluetooth</value></field>
      <field name="ConnectivityNature"><value>Paired</value></field>
    </model>

    <!-- 6. DeviceEvent -->
    <model type="DeviceEvent" id="m-6">
      <field name="StartTime"><value formattedTimestamp="2025-06-02T14:00:00-03:00"/></field>
      <field name="EventType"><value>ScreenUnlock</value></field>
      <field name="Value"><value>Biometric</value></field>
      <multiModelField name="Additional_Info">
        <model type="KeyValueModel" id="de-1"><field name="Key"><value>Method</value></field><field name="Value"><value>FaceID</value></field></model>
      </multiModelField>
    </model>

    <!-- 7. Notification -->
    <model type="Notification" id="m-7">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T14:30:00-03:00"/></field>
      <field name="Source"><value>WhatsApp</value></field>
      <field name="Body"><value>Nova mensagem</value></field>
      <multiField name="Notes"><value>Unread</value></multiField>
    </model>

    <!-- 8. Email -->
    <model type="Email" id="m-8">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T15:00:00-03:00"/></field>
      <field name="Subject"><value>Contrato Sigiloso</value></field>
      <field name="Folder"><value>Inbox</value></field>
      <field name="Status"><value>Read</value></field>
      <field name="From"><value>a@example.com</value></field>
      <multiField name="To"><value>b@example.com</value></multiField>
      <multiField name="Cc"><value>c@example.com</value></multiField>
      <field name="Body"><value>Segue em anexo</value></field>
      <field name="Account"><value>b@example.com</value></field>
    </model>

    <!-- 9. InstantMessage -->
    <model type="InstantMessage" id="m-9">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T15:30:00-03:00"/></field>
      <field name="SourceApplication"><value>Telegram</value></field>
      <field name="From"><value>@alice</value></field>
      <multiField name="To"><value>@bob</value></multiField>
      <field name="Body"><value>Oi Bob</value></field>
    </model>

    <!-- 10. Location (comma + NBSP float) -->
    <model type="Location" id="m-10">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T16:00:00-03:00"/></field>
      <field name="Name"><value>Sede Central</value></field>
      <modelField name="Position">
        <model type="Coordinate">
          <field name="Latitude"><value>-23,550520</value></field>
          <field name="Longitude"><value>-46,` + "\u00a0" + `633308</value></field>
          <field name="Elevation"><value>760,5</value></field>
          <field name="Accuracy"><value>12,3</value></field>
        </model>
      </modelField>
      <modelField name="Address">
        <model type="StreetAddress"><field name="Street1"><value>Av. Paulista, 1000</value></field></model>
      </modelField>
      <jumptargets><targetid>jt-1</targetid><targetid>jt-2</targetid></jumptargets>
    </model>

    <!-- 11. Note -->
    <model type="Note" id="m-11">
      <field name="Title"><value>Lista de Senhas</value></field>
      <field name="Body"><value>Cofre 1234</value></field>
      <field name="Modification"><value formattedTimestamp="2025-06-02T16:30:00-03:00"/></field>
    </model>

    <!-- 12. SearchedItem -->
    <model type="SearchedItem" id="m-12">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T17:00:00-03:00"/></field>
      <field name="Value"><value>como apagar historico</value></field>
      <field name="Source"><value>Google</value></field>
    </model>

    <!-- 13. WebBookmark -->
    <model type="WebBookmark" id="m-13">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T17:30:00-03:00"/></field>
      <field name="Title"><value>Banco X</value></field>
      <field name="Url"><value>https://bancox.example</value></field>
    </model>

    <!-- 14. VisitedPage -->
    <model type="VisitedPage" id="m-14">
      <field name="LastVisited"><value formattedTimestamp="2025-06-02T18:00:00-03:00"/></field>
      <field name="Title"><value>Webmail</value></field>
      <field name="Url"><value>https://mail.example</value></field>
      <field name="VisitCount"><value>12</value></field>
    </model>

    <!-- 15. PoweringEvent -->
    <model type="PoweringEvent" id="m-15">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T18:30:00-03:00"/></field>
      <field name="Event"><value>Shutdown</value></field>
      <field name="Element"><value>Battery</value></field>
      <field name="Description"><value>User initiated</value></field>
    </model>

    <!-- 16. ActivitySensorData -->
    <model type="ActivitySensorData" id="m-16">
      <field name="DeviceName"><value>Apple Watch</value></field>
      <field name="From"><value formattedTimestamp="2025-06-02T18:00:00-03:00"/></field>
      <field name="To"><value formattedTimestamp="2025-06-02T19:00:00-03:00"/></field>
      <field name="TotalSampleCount"><value>3</value></field>
      <multiModelField name="Measurements">
        <model type="Measurement">
          <field name="Type"><value>Steps</value></field>
          <multiModelField name="Samples">
            <model type="Sample"><field name="Count"><value>120</value></field></model>
          </multiModelField>
        </model>
      </multiModelField>
    </model>

    <!-- 17. ApplicationUsage -->
    <model type="ApplicationUsage" id="m-17">
      <field name="Name"><value>Signal</value></field>
      <field name="Identifier"><value>org.thoughtcrime.securesms</value></field>
      <field name="ActiveTime"><value>00:15:00</value></field>
      <field name="EndTime"><value formattedTimestamp="2025-06-02T19:30:00-03:00"/></field>
    </model>

    <!-- 18. LogEntry -->
    <model type="LogEntry" id="m-18">
      <field name="TimeStamp"><value formattedTimestamp="2025-06-02T20:00:00-03:00"/></field>
      <field name="Application"><value>SpringBoard</value></field>
      <field name="Body"><value>App terminated</value></field>
    </model>

    <!-- === Group B: 10 Reference Models === -->
    <!-- 19. Contact -->
    <model type="Contact" id="m-19">
      <field name="Name"><value>Carlos Pereira</value></field>
      <multiField name="Photos"><value>ContactPhoto: carlos_01.jpg</value></multiField>
      <multiModelField name="Entries">
        <model type="PhoneNumber"><field name="Category"><value>Mobile</value></field><field name="Value"><value>+5511912345678</value></field></model>
      </multiModelField>
      <multiField name="UserTags"><value>Suspeito</value></multiField>
    </model>

    <!-- 20. User -->
    <model type="User" id="m-20">
      <field name="Name"><value>Owner</value></field>
      <field name="UserType"><value>Admin</value></field>
      <field name="SerialNumber"><value>SN-999</value></field>
      <nodeField name="Photo"><id name="avatar_42.png"/></nodeField>
    </model>

    <!-- 21. RecognizedDevice -->
    <model type="RecognizedDevice" id="m-21">
      <field name="Name"><value>MacBook Pro</value></field>
      <field name="SerialNumber"><value>C02XYZ</value></field>
      <multiModelField name="DeviceIdentifiers">
        <model type="KeyValueModel"><field name="Key"><value>MAC</value></field><field name="Value"><value>AA:BB:CC:DD:EE:FF</value></field></model>
      </multiModelField>
    </model>

    <!-- 22. Password (valid, invalid b64, invalid UTF-8) -->
    <model type="Password" id="m-22a">
      <field name="Label"><value>WiFi Corp</value></field>
      <field name="Source"><value>Keychain</value></field>
      <field name="Data"><value>` + validPassB64 + `</value></field>
    </model>
    <model type="Password" id="m-22b">
      <field name="Label"><value>Corrupt</value></field>
      <field name="Source"><value>Keychain</value></field>
      <field name="Data"><value>!!!not-base64!!!</value></field>
    </model>
    <model type="Password" id="m-22c">
      <field name="Label"><value>BinaryBlob</value></field>
      <field name="Source"><value>Keychain</value></field>
      <field name="Data"><value>` + invalidUTF8B64 + `</value></field>
    </model>

    <!-- 23. SocialMediaActivity -->
    <model type="SocialMediaActivity" id="m-23">
      <field name="SocialActivityType"><value>Post</value></field>
      <field name="Body"><value>Foto na praia</value></field>
      <field name="Account"><value>@joao</value></field>
      <field name="ReactionsCount"><value>42</value></field>
    </model>

    <!-- 24. UserAccount -->
    <model type="UserAccount" id="m-24">
      <field name="Username"><value>joao.silva</value></field>
      <field name="Source"><value>Instagram</value></field>
      <multiModelField name="Entries">
        <model type="EmailAddress"><field name="Value"><value>joao@example.com</value></field><field name="Verified"><value>true</value></field></model>
      </multiModelField>
    </model>

    <!-- 25. DictionaryWord -->
    <model type="DictionaryWord" id="m-25">
      <field name="Word"><value>criptomoeda</value></field>
      <field name="Frequency"><value>15</value></field>
      <field name="Source"><value>Keyboard</value></field>
    </model>

    <!-- 26. WirelessNetwork -->
    <model type="WirelessNetwork" id="m-26">
      <field name="SSId"><value>Escritorio_5G</value></field>
      <field name="BSSId"><value>11:22:33:44:55:66</value></field>
      <field name="SecurityMode"><value>WPA2</value></field>
      <field name="Password"><value>wifi123</value></field>
    </model>

    <!-- 27. Journey -->
    <model type="Journey" id="m-27">
      <field name="Name"><value>Trajeto Casa-Trabalho</value></field>
      <multiModelField name="WayPoints">
        <model type="Location" id="wp-1">
          <field name="Source"><value>Maps</value></field>
          <field name="Type"><value>Start</value></field>
          <modelField name="Position"><model type="Coordinate"><field name="Latitude"><value>-23.5</value></field><field name="Longitude"><value>-46.6</value></field></model></modelField>
        </model>
      </multiModelField>
    </model>

    <!-- 28. CalendarEntry -->
    <model type="CalendarEntry" id="m-28">
      <field name="Subject"><value>Reunião Sigilosa</value></field>
      <field name="StartDate"><value formattedTimestamp="2025-05-15T10:00:00-03:00"/></field>
      <field name="Location"><value>Sala 4</value></field>
      <field name="RepeatInterval"><value>Weekly</value></field>
      <field name="RepeatUntil"><value>2025-12-31</value></field>
    </model>
  </decodedData>
</project>`

	dbPath := filepath.Join(t.TempDir(), "test.ufdr.db")
	w, err := store.NewWriter(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	res, err := ParseStream(context.Background(), strings.NewReader(xmlDoc), w, Options{
		CutoffEpoch:   cutoffEpoch,
		DefaultLoc:    loc,
		AllTimestamps: false,
		TotalBytes:    int64(len(xmlDoc)),
	})
	if err != nil {
		w.Abort()
		t.Fatalf("ParseStream failed: %v", err)
	}
	if err := w.WriteExtractions(res.Extractions); err != nil {
		w.Abort()
		t.Fatal(err)
	}
	if err := w.BuildIndexesAndFTS(context.Background()); err != nil {
		w.Abort()
		t.Fatal(err)
	}
	if err := w.Finalize(); err != nil {
		t.Fatal(err)
	}

	// Verify ParseResult metadata
	if res.ExaminerName != "Perito Silva" || res.CaseNumber != "IPL-2025-001" || res.MalwareScanPerformed != "Yes" {
		t.Fatalf("unexpected case metadata: %+v", res)
	}
	if len(res.Extractions) != 1 || res.Extractions[0].Integrity != "Pass" {
		t.Fatalf("unexpected extractions: %+v", res.Extractions)
	}
	if !strings.Contains(res.Extractions[0].MetadataJSON, `"111111111111111","222222222222222"`) {
		t.Fatalf("repeated IMEI should serialize as JSON array, got %s", res.Extractions[0].MetadataJSON)
	}

	// Open SQLite and assert all 28 models + forensic rules!
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// 1. Check all 28 distinct model types exist
	var distinctModels int
	if err := db.QueryRow(`SELECT COUNT(DISTINCT model_type) FROM artifacts`).Scan(&distinctModels); err != nil {
		t.Fatal(err)
	}
	if distinctModels != 28 {
		t.Fatalf("expected all 28 model types, got %d", distinctModels)
	}

	// 2. Check File 1 has BOTH is_after_cutoff=1 AND is_timestamp_manipulated=1 + mobile DB match!
	var isAfter, isManip int
	var dbDesc string
	if err := db.QueryRow(`SELECT is_after_cutoff, is_timestamp_manipulated, important_db_desc FROM files WHERE file_name = 'msgstore.db'`).Scan(&isAfter, &isManip, &dbDesc); err != nil {
		t.Fatal(err)
	}
	if isAfter != 1 || isManip != 1 || dbDesc == "" {
		t.Fatalf("File 1 flags wrong: isAfter=%d isManip=%d dbDesc=%q", isAfter, isManip, dbDesc)
	}

	// Check File 2 was discarded, File 3 kept with is_after_cutoff=0, is_timestamp_manipulated=1
	var totalFiles int
	_ = db.QueryRow(`SELECT COUNT(*) FROM files`).Scan(&totalFiles)
	if totalFiles != 2 {
		t.Fatalf("expected 2 retained files (File 1 + File 3), got %d", totalFiles)
	}

	// 3. Check AppsUsageLog: old discarded, no-ts kept with has_valid_timestamp=0
	var noTS int
	if err := db.QueryRow(`SELECT has_valid_timestamp FROM artifacts WHERE xml_id = 'm-1-nots'`).Scan(&noTS); err != nil {
		t.Fatal(err)
	}
	if noTS != 0 {
		t.Fatalf("expected has_valid_timestamp=0 for m-1-nots, got %d", noTS)
	}
	var oldCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM artifacts WHERE xml_id = 'm-1-old'`).Scan(&oldCount)
	if oldCount != 0 {
		t.Fatal("expected pre-cutoff AppsUsageLog to be discarded")
	}

	// 4. Check Call source fallback
	var srcSMB, srcWA string
	_ = db.QueryRow(`SELECT source FROM artifacts WHERE xml_id = 'm-2'`).Scan(&srcSMB)
	_ = db.QueryRow(`SELECT source FROM artifacts WHERE xml_id = 'm-2b'`).Scan(&srcWA)
	if srcSMB != "WhatsApp Business" || srcWA != "WhatsApp" {
		t.Fatalf("Call source fallback wrong: SMB=%q WA=%q", srcSMB, srcWA)
	}

	// 5. Check Password decoding (valid, invalid b64, invalid UTF-8)
	checkPass := func(xmlID string, wantOK bool, wantDecoded string) {
		var pj string
		if err := db.QueryRow(`SELECT payload_json FROM artifacts WHERE xml_id = ?`, xmlID).Scan(&pj); err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(pj), &m)
		if m["decode_ok"] != wantOK || m["decoded_password"] != wantDecoded {
			t.Fatalf("Password %s mismatch: %+v", xmlID, m)
		}
	}
	checkPass("m-22a", true, "S3cr3t!Pass")
	checkPass("m-22b", false, "")
	checkPass("m-22c", false, "")

	// 6. Check Location comma & NBSP floats + jumptargets
	var locJSON string
	_ = db.QueryRow(`SELECT payload_json FROM artifacts WHERE xml_id = 'm-10'`).Scan(&locJSON)
	var locMap map[string]any
	_ = json.Unmarshal([]byte(locJSON), &locMap)
	pos := locMap["position"].(map[string]any)
	if pos["latitude"].(float64) != -23.55052 || pos["longitude"].(float64) != -46.633308 {
		t.Fatalf("Location float parse failed: %+v", pos)
	}
	if len(locMap["jumptargets"].([]any)) != 2 {
		t.Fatalf("Location jumptargets missing: %+v", locMap)
	}

	// 7. Check Contact photo prefix stripped
	var contactJSON string
	_ = db.QueryRow(`SELECT payload_json FROM artifacts WHERE xml_id = 'm-19'`).Scan(&contactJSON)
	if !strings.Contains(contactJSON, `"carlos_01.jpg"`) || strings.Contains(contactJSON, `ContactPhoto:`) {
		t.Fatalf("Contact photo prefix not stripped: %s", contactJSON)
	}

	// 8. Check User nodeField photo_id
	var userJSON string
	_ = db.QueryRow(`SELECT payload_json FROM artifacts WHERE xml_id = 'm-20'`).Scan(&userJSON)
	if !strings.Contains(userJSON, `"photo_id":"avatar_42.png"`) {
		t.Fatalf("User photo_id missing: %s", userJSON)
	}

	// 9. Check CalendarEntry Repeat* fields
	var calJSON string
	_ = db.QueryRow(`SELECT payload_json FROM artifacts WHERE xml_id = 'm-28'`).Scan(&calJSON)
	if !strings.Contains(calJSON, `"RepeatInterval":"Weekly"`) || !strings.Contains(calJSON, `"RepeatUntil":"2025-12-31"`) {
		t.Fatalf("CalendarEntry Repeat* missing: %s", calJSON)
	}

	// 10. Check FTS5 search with diacritic folding (remove_diacritics 2: "operacao" matches "Operação")
	var ftsHits int
	if err := db.QueryRow(`SELECT COUNT(*) FROM artifacts_fts WHERE artifacts_fts MATCH 'operacao'`).Scan(&ftsHits); err != nil {
		t.Fatal(err)
	}
	if ftsHits < 1 {
		t.Fatalf("expected FTS5 diacritic-folded hit for 'operacao', got %d", ftsHits)
	}
}
