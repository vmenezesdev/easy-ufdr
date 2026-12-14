import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_selector/file_selector.dart';
import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

import '../models/models.dart';
import '../state/app_controller.dart';
import '../utils/forensic_helpers.dart';
import 'adaptive_layout.dart';
import 'app_theme.dart';

class IntakeScreen extends StatefulWidget {
  final AppController controller;

  const IntakeScreen({super.key, required this.controller});

  @override
  State<IntakeScreen> createState() => _IntakeScreenState();
}

class _IntakeScreenState extends State<IntakeScreen> {
  final _formKey = GlobalKey<FormState>();
  final _cutoffCtrl = TextEditingController();
  final _customTzCtrl = TextEditingController(text: 'UTC-3');
  final _clientCtrl = TextEditingController();
  final _caseCtrl = TextEditingController();

  static const _tzPresets = [
    'UTC-3',
    'UTC-4',
    'UTC-5',
    'UTC-2',
    'UTC',
    'UTC+1',
    'UTC+2',
    'Personalizado',
  ];

  String _selectedTz = 'UTC-3';
  bool _allTimestamps = false;
  bool _isDragging = false;
  bool _advancedExpanded = false;

  @override
  void initState() {
    super.initState();
    _cutoffCtrl.text = DateFormat('dd/MM/yyyy HH:mm').format(DateTime.now());
  }

  @override
  void dispose() {
    _cutoffCtrl.dispose();
    _customTzCtrl.dispose();
    _clientCtrl.dispose();
    _caseCtrl.dispose();
    super.dispose();
  }

  String get _effectiveTz =>
      _selectedTz == 'Personalizado' ? _customTzCtrl.text.trim() : _selectedTz;

  DateTime? _tryParseInput(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return null;
    for (final pattern in const [
      'dd/MM/yyyy HH:mm:ss',
      'dd/MM/yyyy HH:mm',
      'dd/MM/yyyy',
    ]) {
      try {
        return DateFormat(pattern).parseStrict(trimmed);
      } catch (_) {}
    }
    return DateTime.tryParse(trimmed);
  }

  bool get _hasValidDate => _cutoffCtrl.text.trim().isNotEmpty;

  Future<void> _pickFiles() async {
    const typeGroup = XTypeGroup(
      label: 'Arquivos UFDR',
      extensions: [
        'ufdr',
        'zip',
        'xml',
        'z01',
        'z02',
        'z03',
        'z04',
        'z05',
        'sha256',
        'sha256sum',
        'txt',
        'db',
      ],
    );
    final files = await openFiles(acceptedTypeGroups: [typeGroup]);
    if (files.isEmpty) return;
    await widget.controller.addInputPaths(files.map((f) => f.path).toList());
  }

  Future<void> _pickChecksum() async {
    const typeGroup = XTypeGroup(
      label: 'Checksum SHA-256',
      extensions: ['sha256', 'sha256sum', 'txt'],
    );
    final file = await openFile(acceptedTypeGroups: [typeGroup]);
    if (file == null) return;
    widget.controller.selectChecksumPath(file.path);
  }

  DateTime _parseCurrentInputOrNow() {
    return _tryParseInput(_cutoffCtrl.text) ?? DateTime.now();
  }

  Future<void> _pickDateTime() async {
    final initial = _parseCurrentInputOrNow();
    final date = await showDatePicker(
      context: context,
      initialDate: initial,
      firstDate: DateTime(2000),
      lastDate: DateTime(2100),
    );
    if (date == null || !mounted) return;
    final time = await showTimePicker(
      context: context,
      initialTime: TimeOfDay.fromDateTime(initial),
    );
    final dt = DateTime(
      date.year,
      date.month,
      date.day,
      time?.hour ?? initial.hour,
      time?.minute ?? initial.minute,
    );
    setState(() {
      _cutoffCtrl.text = DateFormat('dd/MM/yyyy HH:mm').format(dt);
    });
  }

  void _submitAnalysis() {
    if (widget.controller.selectedCandidate == null) return;
    if (!(_formKey.currentState?.validate() ?? false)) return;

    widget.controller.startAnalysis(
      cutoff: _cutoffCtrl.text.trim(),
      timezone: _effectiveTz.isEmpty ? 'UTC-3' : _effectiveTz,
      clientName: _clientCtrl.text.trim(),
      caseLabel: _caseCtrl.text.trim(),
      allTimestamps: _allTimestamps,
    );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final hasCandidate = ctrl.selectedCandidate != null;
    final canStart = hasCandidate && _hasValidDate && !ctrl.isRunningTask;

    return LayoutBuilder(
      builder: (context, constraints) {
        final layout = AdaptiveMetrics.fromWidth(
          constraints.maxWidth,
          height: constraints.maxHeight,
        );
        final useDesktopWorkbench = constraints.maxWidth >= 1040;

        final headerBlock = Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Triagem de extrações UFDR',
              style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
            const SizedBox(height: 6),
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 660),
              child: Text(
                'Selecione a extração, informe a data da apreensão e revise as inconsistências antes de aprofundar na Análise Pericial.',
                style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: cs.onSurfaceVariant,
                    ),
              ),
            ),
          ],
        );

        final errorBanner = ctrl.intakeError == null
            ? null
            : Card(
                color: fc.criticalContainer,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.error_outline, color: fc.critical, size: 20),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          ctrl.intakeError!,
                          style: Theme.of(context)
                              .textTheme
                              .bodySmall
                              ?.copyWith(color: fc.onCriticalContainer),
                        ),
                      ),
                      const SizedBox(width: 8),
                      TextButton(
                        onPressed: ctrl.clearIntake,
                        child: const Text('Fechar'),
                      ),
                    ],
                  ),
                ),
              );

        final primaryColumn = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (errorBanner != null) ...[
              errorBanner,
              const SizedBox(height: 16),
            ],
            _buildEvidenceCard(context, ctrl, layout),
            const SizedBox(height: 16),
            _buildCutoffAndActionCard(context, ctrl, canStart, layout),
          ],
        );

        final contextualColumn = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            _buildCaseAndForensicOptionsCard(context, ctrl),
            const SizedBox(height: 16),
            if (ctrl.recentCases.isNotEmpty)
              _buildRecentCasesSection(
                context,
                ctrl,
                asSidePane: useDesktopWorkbench,
              )
            else if (useDesktopWorkbench)
              _buildChecksOverviewCard(context),
          ],
        );

        return SingleChildScrollView(
          padding: EdgeInsets.symmetric(
            horizontal: layout.pagePadding,
            vertical: layout.isCompact ? 16 : 24,
          ),
          child: Center(
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: useDesktopWorkbench ? 1240 : 740,
              ),
              child: Form(
                key: _formKey,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    headerBlock,
                    SizedBox(height: layout.isCompact ? 16 : 24),
                    if (useDesktopWorkbench)
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Expanded(flex: 7, child: primaryColumn),
                          const SizedBox(width: 24),
                          Expanded(flex: 5, child: contextualColumn),
                        ],
                      )
                    else ...[
                      primaryColumn,
                      const SizedBox(height: 16),
                      contextualColumn,
                    ],
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }

  /// Single clean Material 3 card summarizing the automatic verification criteria.
  Widget _buildChecksOverviewCard(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    const checks = [
      (
        Icons.schedule_outlined,
        'Inversão temporal (M < C)',
        'Detecta arquivos modificados antes da própria criação.',
      ),
      (
        Icons.event_busy_outlined,
        'Alterações pós-apreensão',
        'Identifica atividade registrada após a data da apreensão.',
      ),
      (
        Icons.fingerprint,
        'Integridade SHA-256',
        'Calcula e valida hashes do pacote UFDR, XML e resultado.',
      ),
      (
        Icons.lock_outline,
        'Processamento local',
        'Execução offline com preservação da cadeia de custódia.',
      ),
    ];

    return Card(
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const PaneHeaderBar(
            title: 'Verificações automáticas',
            subtitle: 'Executadas em todas as extrações',
          ),
          for (var i = 0; i < checks.length; i++) ...[
            if (i > 0) const Divider(height: 1),
            ListTile(
              dense: true,
              leading: Icon(
                checks[i].$1,
                size: 20,
                color: cs.onSurfaceVariant,
              ),
              title: Text(
                checks[i].$2,
                style: Theme.of(context)
                    .textTheme
                    .bodyMedium
                    ?.copyWith(fontWeight: FontWeight.w500),
              ),
              subtitle: Text(
                checks[i].$3,
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(color: cs.onSurfaceVariant),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildEvidenceCard(
    BuildContext context,
    AppController ctrl,
    AdaptiveMetrics layout,
  ) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final inspect = ctrl.inspectResult;
    final cand = ctrl.selectedCandidate;

    return Card(
      child: Padding(
        padding: EdgeInsets.all(layout.cardPadding),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                _StepBadge(
                  number: '1',
                  done: cand != null,
                  active: cand == null,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    'Arquivo da extração',
                    style: Theme.of(context).textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                ),
                if (inspect != null)
                  TextButton.icon(
                    onPressed: ctrl.clearIntake,
                    icon: const Icon(Icons.refresh, size: 16),
                    label: Text(layout.isCompact ? 'Trocar' : 'Trocar arquivo'),
                  ),
              ],
            ),
            const SizedBox(height: 14),
            if (cand == null)
              DropTarget(
                onDragEntered: (_) => setState(() => _isDragging = true),
                onDragExited: (_) => setState(() => _isDragging = false),
                onDragDone: (details) async {
                  setState(() => _isDragging = false);
                  await ctrl
                      .addInputPaths(details.files.map((f) => f.path).toList());
                },
                child: AnimatedContainer(
                  duration: AdaptiveMetrics.motion(context, 150),
                  decoration: BoxDecoration(
                    color: _isDragging
                        ? cs.primaryContainer.withValues(alpha: 0.4)
                        : cs.surfaceContainerLow,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: _isDragging ? cs.primary : cs.outlineVariant,
                      width: _isDragging ? 2 : 1,
                    ),
                  ),
                  child: InkWell(
                    onTap: _pickFiles,
                    borderRadius: BorderRadius.circular(12),
                    child: Padding(
                      padding: EdgeInsets.symmetric(
                        vertical: layout.isCompact ? 20 : 28,
                        horizontal: layout.isCompact ? 14 : 20,
                      ),
                      child: Column(
                        children: [
                          Icon(
                            _isDragging
                                ? Icons.file_download_outlined
                                : Icons.upload_file_outlined,
                            size: 32,
                            color: cs.primary,
                          ),
                          const SizedBox(height: 10),
                          Text(
                            _isDragging
                                ? 'Solte o arquivo aqui'
                                : 'Arraste o arquivo UFDR, ZIP ou XML aqui',
                            style: Theme.of(context)
                                .textTheme
                                .titleMedium
                                ?.copyWith(fontWeight: FontWeight.w500),
                            textAlign: TextAlign.center,
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'Aceita .ufdr, .zip, volumes .z01..zNN, report.xml, .sha256 ou caso salvo (.ufdr.db)',
                            style: Theme.of(context)
                                .textTheme
                                .bodySmall
                                ?.copyWith(color: cs.onSurfaceVariant),
                            textAlign: TextAlign.center,
                          ),
                          const SizedBox(height: 16),
                          FilledButton.tonalIcon(
                            onPressed: _pickFiles,
                            icon: const Icon(Icons.folder_open, size: 18),
                            label: const Text('Selecionar arquivos'),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              )
            else
              Container(
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: fc.okContainer,
                  borderRadius: BorderRadius.circular(12),
                ),
                child: LayoutBuilder(
                  builder: (context, c) {
                    final narrow = c.maxWidth < 400;
                    final info = Row(
                      children: [
                        Icon(Icons.check_circle_outline,
                            color: fc.ok, size: 22),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                cand.label,
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context)
                                    .textTheme
                                    .titleSmall
                                    ?.copyWith(
                                      fontWeight: FontWeight.w600,
                                      color: fc.onOkContainer,
                                    ),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                '${formatFileSize(cand.sizeBytes)} · '
                                '${cand.containerPaths.length > 1 ? "${cand.containerPaths.length} volumes divididos" : cand.sourceType.toUpperCase()}'
                                '${ctrl.selectedChecksumPath != null ? " · Checksum: ${p.basename(ctrl.selectedChecksumPath!)}" : ""}',
                                style: Theme.of(context)
                                    .textTheme
                                    .bodySmall
                                    ?.copyWith(color: fc.onOkContainer),
                              ),
                            ],
                          ),
                        ),
                      ],
                    );

                    final addBtn = OutlinedButton(
                      onPressed: _pickFiles,
                      child: const Text('Adicionar'),
                    );

                    if (narrow) {
                      return Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          info,
                          const SizedBox(height: 10),
                          addBtn,
                        ],
                      );
                    }
                    return Row(
                      children: [
                        Expanded(child: info),
                        const SizedBox(width: 10),
                        addBtn,
                      ],
                    );
                  },
                ),
              ),
            if (ctrl.isInspecting) ...[
              const SizedBox(height: 14),
              const LinearProgressIndicator(),
              const SizedBox(height: 6),
              Text(
                'Inspecionando conteúdo do arquivo...',
                style: Theme.of(context)
                    .textTheme
                    .bodySmall
                    ?.copyWith(color: cs.onSurfaceVariant),
              ),
            ],
            if (inspect != null) ...[
              for (final w in inspect.warnings) ...[
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: fc.highContainer,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.warning_amber, size: 18, color: fc.high),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          w,
                          style: Theme.of(context)
                              .textTheme
                              .bodySmall
                              ?.copyWith(color: fc.onHighContainer),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
              if (inspect.existingDbs.isNotEmpty) ...[
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final dbPath in inspect.existingDbs)
                      ActionChip(
                        avatar: const Icon(Icons.description_outlined, size: 16),
                        label: Text('Abrir ${p.basename(dbPath)}'),
                        onPressed: () => ctrl.openCaseDb(dbPath),
                      ),
                  ],
                ),
              ],
              if (inspect.candidates.length > 1) ...[
                const SizedBox(height: 12),
                Text(
                  'Múltiplos relatórios XML encontrados (${inspect.candidates.length}) — escolha qual analisar:',
                  style: Theme.of(context).textTheme.labelMedium?.copyWith(
                        color: cs.onSurfaceVariant,
                      ),
                ),
                const SizedBox(height: 6),
                RadioGroup<String>(
                  groupValue: ctrl.selectedCandidate?.id,
                  onChanged: (val) {
                    if (val == null) return;
                    final match = inspect.candidates
                        .where((c) => c.id == val)
                        .firstOrNull;
                    if (match != null) ctrl.selectCandidate(match);
                  },
                  child: Column(
                    children: [
                      for (final c in inspect.candidates)
                        RadioListTile<String>(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          value: c.id,
                          title: Text(c.label),
                          subtitle: Text(
                            '${formatFileSize(c.sizeBytes)} · '
                            '${c.sourceType.toUpperCase()}'
                            '${c.isPrimaryReport ? " · Principal" : ""}',
                          ),
                        ),
                    ],
                  ),
                ),
              ],
              if (inspect.candidates.isEmpty && inspect.existingDbs.isEmpty) ...[
                const SizedBox(height: 12),
                Text(
                  'Nenhum arquivo report.xml válido foi encontrado nos itens selecionados.',
                  style: TextStyle(color: cs.error),
                ),
              ],
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildCutoffAndActionCard(
    BuildContext context,
    AppController ctrl,
    bool canStart,
    AdaptiveMetrics layout,
  ) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final hasCandidate = ctrl.selectedCandidate != null;
    final parsedPreview = _tryParseInput(_cutoffCtrl.text);
    final tzLabel = _effectiveTz.isEmpty ? 'UTC-3' : _effectiveTz;

    return Card(
      child: Padding(
        padding: EdgeInsets.all(layout.cardPadding),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 10,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              alignment: WrapAlignment.spaceBetween,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    _StepBadge(
                      number: '2',
                      done: hasCandidate && _hasValidDate,
                      active: hasCandidate,
                    ),
                    const SizedBox(width: 10),
                    Flexible(
                      child: Text(
                        'Data da apreensão',
                        style: Theme.of(context).textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                      ),
                    ),
                  ],
                ),
                ActionChip(
                  avatar: const Icon(Icons.public, size: 16),
                  label: Text('Fuso: $tzLabel'),
                  tooltip: 'Alterar fuso horário nas opções do caso',
                  onPressed: () => setState(() => _advancedExpanded = true),
                ),
              ],
            ),
            const SizedBox(height: 14),
            TextFormField(
              controller: _cutoffCtrl,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: 'Data e hora da apreensão (corte temporal)',
                hintText: 'DD/MM/AAAA HH:MM (ex.: 15/06/2025 14:30)',
                prefixIcon: const Icon(Icons.event_outlined),
                suffixIcon: Padding(
                  padding: const EdgeInsets.only(right: 4),
                  child: IconButton(
                    tooltip: 'Escolher data e hora no calendário',
                    icon: const Icon(Icons.calendar_month_outlined),
                    onPressed: _pickDateTime,
                  ),
                ),
              ),
              validator: (v) {
                if (v == null || v.trim().isEmpty) {
                  return 'Informe a data e hora da apreensão';
                }
                return null;
              },
            ),
            const SizedBox(height: 8),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(
                  parsedPreview != null
                      ? Icons.info_outline
                      : Icons.warning_amber_rounded,
                  size: 16,
                  color: parsedPreview != null ? cs.onSurfaceVariant : fc.high,
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    parsedPreview != null
                        ? 'Arquivos modificados a partir de ${DateFormat('dd/MM/yyyy HH:mm').format(parsedPreview)} ($tzLabel) ou com inversão temporal (M < C) serão destacados primeiro.'
                        : 'Use o formato DD/MM/AAAA HH:MM (ex.: 15/06/2025 14:30) ou escolha no calendário.',
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: parsedPreview != null
                              ? cs.onSurfaceVariant
                              : fc.onHighContainer,
                        ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            SizedBox(
              height: 46,
              child: FilledButton.icon(
                onPressed: canStart ? _submitAnalysis : null,
                icon: const Icon(Icons.fact_check_outlined),
                label: Text(
                  hasCandidate
                      ? 'Verificar inconsistências'
                      : 'Selecione um arquivo acima para verificar',
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCaseAndForensicOptionsCard(
    BuildContext context,
    AppController ctrl,
  ) {
    final cs = Theme.of(context).colorScheme;
    final summaryParts = [
      'Fuso ${_effectiveTz.isEmpty ? "UTC-3" : _effectiveTz}',
      ctrl.selectedChecksumPath != null
          ? 'Checksum: ${p.basename(ctrl.selectedChecksumPath!)}'
          : 'Sem checksum externo',
      _allTimestamps ? 'Histórico completo' : 'Apenas pós-apreensão',
    ].join(' · ');

    return Card(
      clipBehavior: Clip.antiAlias,
      child: ExpansionTile(
        key: ValueKey('case-opts-$_advancedExpanded'),
        initiallyExpanded: _advancedExpanded,
        onExpansionChanged: (v) => setState(() => _advancedExpanded = v),
        leading: Icon(Icons.tune, color: cs.onSurfaceVariant, size: 20),
        title: Text(
          'Dados do caso e opções periciais',
          style: Theme.of(context).textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
        ),
        subtitle: Text(
          summaryParts,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                color: cs.onSurfaceVariant,
              ),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        childrenPadding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
        children: [
          const Divider(height: 1),
          const SizedBox(height: 14),
          LayoutBuilder(
            builder: (context, c) {
              final stack = c.maxWidth < 560;
              final caseField = TextFormField(
                controller: _caseCtrl,
                decoration: const InputDecoration(
                  labelText: 'Nome do caso / processo (opcional)',
                  hintText: 'Ex.: Processo 0001234-56.2025',
                ),
              );
              final clientField = TextFormField(
                controller: _clientCtrl,
                decoration: const InputDecoration(
                  labelText: 'Cliente / Parte (opcional)',
                ),
              );

              final tzField = DropdownButtonFormField<String>(
                initialValue: _selectedTz,
                isExpanded: true,
                decoration: const InputDecoration(
                  labelText: 'Fuso horário da apreensão',
                ),
                items: _tzPresets
                    .map((tz) => DropdownMenuItem(value: tz, child: Text(tz)))
                    .toList(),
                onChanged: (v) {
                  if (v != null) setState(() => _selectedTz = v);
                },
              );

              final customTzField = TextFormField(
                controller: _customTzCtrl,
                decoration: const InputDecoration(
                  labelText: 'Offset personalizado (ex.: +05:30)',
                ),
                validator: (v) {
                  if (_selectedTz == 'Personalizado' &&
                      (v == null || v.trim().isEmpty)) {
                    return 'Informe o fuso horário';
                  }
                  return null;
                },
              );

              final checksumBox = Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                decoration: BoxDecoration(
                  color: cs.surfaceContainerLow,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: cs.outlineVariant),
                ),
                child: Row(
                  children: [
                    Icon(
                      Icons.verified_user_outlined,
                      size: 18,
                      color: cs.onSurfaceVariant,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'Checksum SHA-256 externo',
                            style: Theme.of(context).textTheme.labelMedium,
                          ),
                          Text(
                            ctrl.selectedChecksumPath != null
                                ? p.basename(ctrl.selectedChecksumPath!)
                                : 'Nenhum selecionado',
                            style: Theme.of(context)
                                .textTheme
                                .bodySmall
                                ?.copyWith(color: cs.onSurfaceVariant),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ],
                      ),
                    ),
                    if (ctrl.selectedChecksumPath != null)
                      IconButton(
                        tooltip: 'Remover checksum',
                        icon: const Icon(Icons.close, size: 18),
                        onPressed: () => ctrl.selectChecksumPath(null),
                      ),
                    TextButton(
                      onPressed: _pickChecksum,
                      child: Text(
                        ctrl.selectedChecksumPath != null
                            ? 'Trocar'
                            : 'Selecionar',
                      ),
                    ),
                  ],
                ),
              );

              if (stack) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    caseField,
                    const SizedBox(height: 12),
                    clientField,
                    const SizedBox(height: 12),
                    tzField,
                    if (_selectedTz == 'Personalizado') ...[
                      const SizedBox(height: 12),
                      customTzField,
                    ],
                    const SizedBox(height: 12),
                    checksumBox,
                  ],
                );
              }

              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Expanded(child: caseField),
                      const SizedBox(width: 12),
                      Expanded(child: clientField),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(flex: 2, child: tzField),
                      if (_selectedTz == 'Personalizado') ...[
                        const SizedBox(width: 12),
                        Expanded(flex: 2, child: customTzField),
                      ],
                      const SizedBox(width: 12),
                      Expanded(flex: 3, child: checksumBox),
                    ],
                  ),
                ],
              );
            },
          ),
          const SizedBox(height: 10),
          CheckboxListTile(
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            value: _allTimestamps,
            onChanged: (v) => setState(() => _allTimestamps = v ?? false),
            title: const Text(
              'Indexar também registros anteriores à apreensão',
            ),
            subtitle: const Text(
              'Mantém o histórico anterior no arquivo de caso (.ufdr.db) para análise pericial completa.',
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRecentCasesSection(
    BuildContext context,
    AppController ctrl, {
    bool asSidePane = false,
  }) {
    final cs = Theme.of(context).colorScheme;
    final items = ctrl.recentCases.take(asSidePane ? 6 : 4).toList();

    return Card(
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          PaneHeaderBar(
            icon: Icons.history,
            title: 'Casos recentes',
            trailing: Text(
              pluralize(ctrl.recentCases.length, 'salvo', 'salvos'),
              style: Theme.of(context).textTheme.labelSmall?.copyWith(
                    color: cs.onSurfaceVariant,
                    fontFeatures: kTabularFigures,
                  ),
            ),
          ),
          for (var i = 0; i < items.length; i++) ...[
            if (i > 0) const Divider(height: 1),
            ListTile(
              dense: asSidePane,
              leading: Icon(
                Icons.description_outlined,
                color: cs.onSurfaceVariant,
              ),
              title: Text(
                items[i].meta.displayTitle,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontWeight: FontWeight.w500),
              ),
              subtitle: Text(
                'Apreensão: ${formatLocalTimestamp(items[i].meta.cutoffUtc, items[i].meta.timezoneOffset, includeTz: false)} · '
                '${formatFileSize(items[i].fileSizeBytes)}',
                overflow: TextOverflow.ellipsis,
              ),
              trailing: Icon(
                Icons.chevron_right,
                size: 18,
                color: cs.onSurfaceVariant,
              ),
              onTap: () => ctrl.openCaseDb(items[i].dbPath),
            ),
          ],
        ],
      ),
    );
  }
}

class _StepBadge extends StatelessWidget {
  final String number;
  final bool done;
  final bool active;

  const _StepBadge({
    required this.number,
    required this.done,
    required this.active,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    final bg = done
        ? fc.ok
        : active
            ? cs.primary
            : cs.surfaceContainerHighest;
    final fg = done
        ? Colors.white
        : active
            ? cs.onPrimary
            : cs.onSurfaceVariant;

    return AnimatedContainer(
      duration: AdaptiveMetrics.motion(context, 160),
      width: 24,
      height: 24,
      decoration: BoxDecoration(
        color: bg,
        shape: BoxShape.circle,
      ),
      alignment: Alignment.center,
      child: done
          ? Icon(Icons.check, size: 14, color: fg)
          : Text(
              number,
              style: TextStyle(
                color: fg,
                fontSize: 12,
                fontWeight: FontWeight.w600,
                fontFeatures: kTabularFigures,
              ),
            ),
    );
  }
}
