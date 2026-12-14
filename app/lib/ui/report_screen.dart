import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../state/app_controller.dart';
import '../utils/forensic_helpers.dart';
import 'adaptive_layout.dart';
import 'app_theme.dart';
import 'detailed_view.dart';
import 'executive_view.dart';

class ReportScreen extends StatefulWidget {
  final AppController controller;

  const ReportScreen({super.key, required this.controller});

  @override
  State<ReportScreen> createState() => _ReportScreenState();
}

class _ReportScreenState extends State<ReportScreen> {
  bool _showHashesPanel = false;

  Future<void> _exportWithSaveDialog(
    String format,
    String ext,
    String label,
  ) async {
    final summary = widget.controller.activeSummary;
    if (summary == null) return;
    final slug = summary.meta.displayTitle
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '_');
    final loc = await getSaveLocation(
      suggestedName: '${slug}_relatorio.$ext',
      acceptedTypeGroups: [
        XTypeGroup(label: label, extensions: [ext]),
      ],
    );
    if (loc == null) return;
    await widget.controller.exportCase(format: format, outPath: loc.path);
  }

  Future<void> _saveCopyOfDb() async {
    final summary = widget.controller.activeSummary;
    if (summary == null) return;
    final slug = summary.meta.displayTitle
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '_');
    final loc = await getSaveLocation(
      suggestedName: '$slug.ufdr.db',
      acceptedTypeGroups: const [
        XTypeGroup(label: 'Caso salvo (.ufdr.db)', extensions: ['db']),
      ],
    );
    if (loc == null) return;
    await widget.controller.saveCopyOfCaseDb(loc.path);
  }

  void _copyPetitionSummary(CaseSummary summary) {
    Clipboard.setData(ClipboardData(text: buildPetitionSummary(summary)));
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        const SnackBar(
          behavior: SnackBarBehavior.floating,
          content: Text('Resumo para petição copiado.'),
          duration: Duration(seconds: 2),
        ),
      );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    return ListenableBuilder(
      listenable: ctrl,
      builder: (context, _) => _buildContent(context, ctrl),
    );
  }

  Widget _buildContent(BuildContext context, AppController ctrl) {
    final summary = ctrl.activeSummary;
    final dbClient = ctrl.dbClient;

    if (summary == null || dbClient == null) {
      return const ForensicEmptyState(
        icon: Icons.folder_off_outlined,
        title: 'Nenhum caso aberto',
        description:
            'Selecione um arquivo UFDR na tela inicial ou abra um caso salvo (.ufdr.db).',
      );
    }

    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final meta = summary.meta;
    final isExecutive = ctrl.reportMode == ReportMode.executive;
    final device = primaryDeviceSummary(summary);
    final cutoffLocal = formatLocalTimestamp(meta.cutoffUtc, meta.timezoneOffset);

    final checksumMismatch = meta.checksumStatus == 'mismatch';
    final checksumMatch = meta.checksumStatus == 'match';

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        if (_showHashesPanel)
          const SingleActivator(LogicalKeyboardKey.escape): () =>
              setState(() => _showHashesPanel = false),
      },
      child: Column(
        children: [
          Material(
            color: cs.surfaceContainerLowest,
            child: LayoutBuilder(
              builder: (context, constraints) {
                final w = constraints.maxWidth;
                final singleRow = w >= 960;
                final veryCompact = w < 520;
                final hPad = w < 640 ? 12.0 : 18.0;

                final titleBlock = Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      meta.displayTitle,
                      style: Theme.of(context).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    Text(
                      '${device.isNotEmpty ? "$device · " : "${meta.xmlFilename} · "}Apreensão: $cutoffLocal',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                );

                final modeSwitcher = SegmentedButton<ReportMode>(
                  showSelectedIcon: false,
                  segments: const [
                    ButtonSegment(
                      value: ReportMode.executive,
                      icon: Icon(Icons.fact_check_outlined, size: 17),
                      label: Text('Triagem'),
                    ),
                    ButtonSegment(
                      value: ReportMode.detailed,
                      icon: Icon(Icons.biotech_outlined, size: 17),
                      label: Text('Análise Pericial'),
                    ),
                  ],
                  selected: {ctrl.reportMode},
                  onSelectionChanged: (sel) => ctrl.setReportMode(sel.first),
                );

                final integrityColor = checksumMismatch
                    ? fc.critical
                    : checksumMatch
                        ? fc.ok
                        : cs.outlineVariant;

                final integrityBtn = veryCompact
                    ? Tooltip(
                        message: 'Integridade e cadeia de custódia',
                        child: IconButton.outlined(
                          onPressed: () => setState(
                            () => _showHashesPanel = !_showHashesPanel,
                          ),
                          style: IconButton.styleFrom(
                            backgroundColor: checksumMismatch
                                ? fc.criticalContainer
                                : _showHashesPanel
                                    ? cs.surfaceContainerLow
                                    : null,
                            side: BorderSide(color: integrityColor),
                          ),
                          icon: Icon(
                            checksumMismatch
                                ? Icons.gpp_bad_outlined
                                : Icons.verified_user_outlined,
                            size: 18,
                            color: checksumMismatch
                                ? fc.critical
                                : checksumMatch
                                    ? fc.ok
                                    : null,
                          ),
                        ),
                      )
                    : OutlinedButton.icon(
                        onPressed: () => setState(
                          () => _showHashesPanel = !_showHashesPanel,
                        ),
                        style: OutlinedButton.styleFrom(
                          backgroundColor: checksumMismatch
                              ? fc.criticalContainer
                              : _showHashesPanel
                                  ? cs.surfaceContainerLow
                                  : null,
                          side: BorderSide(color: integrityColor),
                        ),
                        icon: Icon(
                          checksumMismatch
                              ? Icons.gpp_bad_outlined
                              : Icons.verified_user_outlined,
                          size: 18,
                          color: checksumMismatch
                              ? fc.critical
                              : checksumMatch
                                  ? fc.ok
                                  : null,
                        ),
                        label: Text(
                          'Integridade',
                          style: TextStyle(
                            color: checksumMismatch
                                ? fc.onCriticalContainer
                                : null,
                          ),
                        ),
                      );

                final exportMenu = MenuAnchor(
                  menuChildren: [
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.copy_all_outlined),
                      onPressed: () => _copyPetitionSummary(summary),
                      child: const Text('Copiar resumo para petição'),
                    ),
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.print_outlined),
                      onPressed: ctrl.printOrSavePdf,
                      child: const Text('Imprimir / Salvar PDF'),
                    ),
                    const Divider(height: 1),
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.save_alt),
                      onPressed: _saveCopyOfDb,
                      child: const Text('Salvar cópia do caso (.ufdr.db)'),
                    ),
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.folder_zip_outlined),
                      onPressed: () =>
                          _exportWithSaveDialog('zip', 'zip', 'Pacote ZIP'),
                      child:
                          const Text('Pacote completo ZIP (HTML, JSON e hashes)'),
                    ),
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.html),
                      onPressed: () => _exportWithSaveDialog(
                        'html',
                        'html',
                        'Relatório HTML',
                      ),
                      child: const Text('Relatório HTML autocontido'),
                    ),
                    MenuItemButton(
                      leadingIcon: const Icon(Icons.data_object),
                      onPressed: () =>
                          _exportWithSaveDialog('json', 'json', 'Dados JSON'),
                      child: const Text('Dados técnicos (JSON)'),
                    ),
                  ],
                  builder: (context, menuController, _) {
                    void toggleMenu() {
                      if (menuController.isOpen) {
                        menuController.close();
                      } else {
                        menuController.open();
                      }
                    }

                    if (veryCompact) {
                      return Tooltip(
                        message: 'Exportar ou compartilhar',
                        child: IconButton.filled(
                          onPressed: toggleMenu,
                          icon: const Icon(Icons.download_outlined, size: 18),
                        ),
                      );
                    }
                    return FilledButton.icon(
                      onPressed: toggleMenu,
                      icon: const Icon(Icons.download_outlined, size: 18),
                      label: const Text('Exportar'),
                    );
                  },
                );

                if (singleRow) {
                  return Padding(
                    padding: EdgeInsets.symmetric(horizontal: hPad, vertical: 10),
                    child: Row(
                      children: [
                        Expanded(child: titleBlock),
                        const SizedBox(width: 14),
                        modeSwitcher,
                        const SizedBox(width: 10),
                        integrityBtn,
                        const SizedBox(width: 8),
                        exportMenu,
                      ],
                    ),
                  );
                }

                return Padding(
                  padding: EdgeInsets.fromLTRB(hPad, 10, hPad, 10),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        children: [
                          Expanded(child: titleBlock),
                          const SizedBox(width: 8),
                          integrityBtn,
                          const SizedBox(width: 8),
                          exportMenu,
                        ],
                      ),
                      const SizedBox(height: 10),
                      modeSwitcher,
                    ],
                  ),
                );
              },
            ),
          ),
          const Divider(height: 1),
          AnimatedSize(
            duration: AdaptiveMetrics.motion(context, 200),
            curve: Curves.easeOutCubic,
            alignment: Alignment.topCenter,
            child: _showHashesPanel
                ? _HashesBanner(
                    meta: meta,
                    onClose: () => setState(() => _showHashesPanel = false),
                  )
                : const SizedBox.shrink(),
          ),
          Expanded(
            child: AnimatedSwitcher(
              duration: AdaptiveMetrics.motion(context, 180),
              child: isExecutive
                  ? ExecutiveView(
                      key: const ValueKey('executive'),
                      summary: summary,
                      onOpenDetailed: ({
                        int tabIndex = 0,
                        FilesFilterPreset? filesPreset,
                      }) =>
                          ctrl.setReportMode(
                        ReportMode.detailed,
                        tabIndex: tabIndex,
                        filesPreset: filesPreset,
                      ),
                    )
                  : DetailedView(
                      key: const ValueKey('detailed'),
                      summary: summary,
                      dbClient: dbClient,
                      initialTabIndex: ctrl.detailedTabIndex,
                      filesFilterPreset: ctrl.detailedFilesPreset,
                      filesFilterPresetRevision:
                          ctrl.detailedFilesPresetRevision,
                      onTabChanged: ctrl.setDetailedTabIndex,
                      onBackToTriage: () =>
                          ctrl.setReportMode(ReportMode.executive),
                    ),
            ),
          ),
        ],
      ),
    );
  }
}

class _HashesBanner extends StatelessWidget {
  final CaseMeta meta;
  final VoidCallback onClose;

  const _HashesBanner({required this.meta, required this.onClose});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final isMismatch = meta.checksumStatus == 'mismatch';

    final items = <(String, String)>[
      ('SHA-256 do report.xml', meta.xmlSha256),
      ('SHA-256 do pacote UFDR', meta.containerSha256),
      ('Hash do resultado (SHA-256)', meta.resultHash),
      ('Validação de checksum', translateChecksumStatus(meta.checksumStatus)),
      if (meta.checksumExpected.isNotEmpty)
        ('Checksum esperado', meta.checksumExpected),
      if (meta.containerModTimeUtc.isNotEmpty)
        ('Modificação do pacote (UTC)', meta.containerModTimeUtc),
      if (meta.checksumModTimeUtc.isNotEmpty)
        ('Modificação do checksum (UTC)', meta.checksumModTimeUtc),
    ];

    return Material(
      color: isMismatch ? fc.criticalContainer : cs.surfaceContainerLow,
      child: Column(
        children: [
          LayoutBuilder(
            builder: (context, constraints) {
              final w = constraints.maxWidth;
              final cols = w >= 1180
                  ? 4
                  : w >= 860
                      ? 3
                      : w >= 540
                          ? 2
                          : 1;
              const spacing = 10.0;
              final hPad = w < 640 ? 12.0 : 18.0;

              final rows = <Widget>[];
              for (var i = 0; i < items.length; i += cols) {
                final slice = items.sublist(
                  i,
                  i + cols > items.length ? items.length : i + cols,
                );
                rows.add(
                  Padding(
                    padding: EdgeInsets.only(
                      bottom: i + cols < items.length ? spacing : 0,
                    ),
                    child: IntrinsicHeight(
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          for (var j = 0; j < cols; j++) ...[
                            if (j > 0) const SizedBox(width: spacing),
                            Expanded(
                              child: j < slice.length
                                  ? _HashItem(slice[j].$1, slice[j].$2)
                                  : const SizedBox.shrink(),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                );
              }

              return Padding(
                padding: EdgeInsets.symmetric(horizontal: hPad, vertical: 12),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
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
                            Icon(
                              isMismatch
                                  ? Icons.gpp_bad_outlined
                                  : Icons.verified_user_outlined,
                              size: 18,
                              color: isMismatch ? fc.critical : cs.primary,
                            ),
                            const SizedBox(width: 8),
                            Flexible(
                              child: Text(
                                'Cadeia de custódia e integridade criptográfica',
                                style: Theme.of(context)
                                    .textTheme
                                    .titleSmall
                                    ?.copyWith(
                                      fontWeight: FontWeight.w600,
                                      color: isMismatch
                                          ? fc.onCriticalContainer
                                          : null,
                                    ),
                              ),
                            ),
                          ],
                        ),
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            OutlinedButton.icon(
                              onPressed: () {
                                Clipboard.setData(
                                  ClipboardData(
                                    text: buildChainOfCustodyText(meta),
                                  ),
                                );
                                ScaffoldMessenger.of(context)
                                  ..hideCurrentSnackBar()
                                  ..showSnackBar(
                                    const SnackBar(
                                      behavior: SnackBarBehavior.floating,
                                      content: Text(
                                        'Bloco de cadeia de custódia copiado.',
                                      ),
                                      duration: Duration(seconds: 2),
                                    ),
                                  );
                              },
                              icon: const Icon(Icons.copy_outlined, size: 15),
                              label: const Text('Copiar bloco'),
                            ),
                            const SizedBox(width: 4),
                            IconButton(
                              tooltip: 'Recolher integridade (Esc)',
                              visualDensity: VisualDensity.compact,
                              icon: const Icon(Icons.close, size: 18),
                              onPressed: onClose,
                            ),
                          ],
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    Column(children: rows),
                  ],
                ),
              );
            },
          ),
          const Divider(height: 1),
        ],
      ),
    );
  }
}

class _HashItem extends StatelessWidget {
  final String label;
  final String value;

  const _HashItem(this.label, this.value);

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: cs.surfaceContainerLowest,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  label,
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: cs.onSurfaceVariant,
                      ),
                ),
                const SizedBox(height: 2),
                SelectableText(
                  value.isEmpty ? '—' : value,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        fontFamily: 'Consolas',
                        fontSize: 11.5,
                      ),
                ),
              ],
            ),
          ),
          if (value.isNotEmpty)
            CopyIconButton(
              textToCopy: value,
              tooltip: 'Copiar $label',
              snackbarMessage: '$label copiado.',
              iconSize: 15,
            ),
        ],
      ),
    );
  }
}
