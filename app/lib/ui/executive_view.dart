import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../utils/forensic_helpers.dart';
import 'adaptive_layout.dart';
import 'app_theme.dart';

class ExecutiveView extends StatefulWidget {
  final CaseSummary summary;
  final void Function({int tabIndex, FilesFilterPreset? filesPreset})?
      onOpenDetailed;

  const ExecutiveView({
    super.key,
    required this.summary,
    this.onOpenDetailed,
  });

  @override
  State<ExecutiveView> createState() => _ExecutiveViewState();
}

class _ExecutiveViewState extends State<ExecutiveView> {
  bool _showSidePane = true;
  late Set<String> _expandedFindingIds;

  @override
  void initState() {
    super.initState();
    _expandedFindingIds = {
      if (widget.summary.inconsistencies.isNotEmpty)
        widget.summary.inconsistencies.first.id,
    };
  }

  @override
  void didUpdateWidget(covariant ExecutiveView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.summary.dbPath != widget.summary.dbPath) {
      _expandedFindingIds = {
        if (widget.summary.inconsistencies.isNotEmpty)
          widget.summary.inconsistencies.first.id,
      };
    }
  }

  void _copyToClipboard(BuildContext context, String text, String feedback) {
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          behavior: SnackBarBehavior.floating,
          content: Text(feedback),
          duration: const Duration(seconds: 2),
        ),
      );
  }

  void _toggleFinding(String id) {
    setState(() {
      if (_expandedFindingIds.contains(id)) {
        _expandedFindingIds.remove(id);
      } else {
        _expandedFindingIds.add(id);
      }
    });
  }

  void _toggleAllFindings() {
    final all = widget.summary.inconsistencies.map((e) => e.id).toSet();
    setState(() {
      if (_expandedFindingIds.length == all.length) {
        _expandedFindingIds = all.isEmpty ? {} : {all.first};
      } else {
        _expandedFindingIds = all;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final summary = widget.summary;
    final meta = summary.meta;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final verdict = evaluateCaseVerdict(summary);
    final checks = evaluateConsistencyChecks(summary);
    final device = primaryDeviceSummary(summary);
    final cutoffLocal = formatLocalTimestamp(meta.cutoffUtc, meta.timezoneOffset);

    final verdictColor = fc.colorForSeverity(verdict.severityKey);
    final verdictBg = fc.containerForSeverity(verdict.severityKey);
    final verdictFg = fc.onContainerForSeverity(verdict.severityKey);

    final alertChecksCount = checks
        .where(
          (c) =>
              c.status == CheckStatus.failedCritical ||
              c.status == CheckStatus.failedHigh ||
              c.status == CheckStatus.warning,
        )
        .length;
    final okChecksCount = checks.length - alertChecksCount;
    final allExpanded = summary.inconsistencies.isNotEmpty &&
        _expandedFindingIds.length >= summary.inconsistencies.length;

    return LayoutBuilder(
      builder: (context, viewport) {
        final layout = AdaptiveMetrics.fromWidth(
          viewport.maxWidth,
          height: viewport.maxHeight,
        );
        final useDesktopSplit = viewport.maxWidth >= 1060;

        final verdictBanner = _VerdictBanner(
          verdict: verdict,
          verdictColor: verdictColor,
          verdictBg: verdictBg,
          verdictFg: verdictFg,
          device: device,
          summary: summary,
          onCopyPetition: () => _copyToClipboard(
            context,
            buildPetitionSummary(summary),
            'Resumo para petição copiado.',
          ),
          onOpenDetailed: widget.onOpenDetailed == null
              ? null
              : () => widget.onOpenDetailed!(tabIndex: 0),
          sidePaneCollapsed: useDesktopSplit && !_showSidePane,
          onRestoreSidePane: () => setState(() => _showSidePane = true),
        );

        final metricsStrip = _MetricsSummaryStrip(
          summary: summary,
          onOpenDetailed: widget.onOpenDetailed,
        );

        final findingsSection = summary.inconsistencies.isEmpty
            ? Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Row(
                    children: [
                      Icon(Icons.verified_outlined, size: 28, color: fc.ok),
                      const SizedBox(width: 14),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Sem achados críticos ou temporais',
                              style: Theme.of(context)
                                  .textTheme
                                  .titleSmall
                                  ?.copyWith(fontWeight: FontWeight.w600),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              'Os 5 critérios automáticos passaram para a data da apreensão informada. Use a Análise Pericial para auditar conteúdos específicos.',
                              style: Theme.of(context)
                                  .textTheme
                                  .bodySmall
                                  ?.copyWith(color: cs.onSurfaceVariant),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              )
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SectionHeader(
                    title:
                        'Inconsistências encontradas (${summary.inconsistencies.length})',
                    subtitle:
                        'Ordenadas por gravidade. Selecione um achado para ver exemplos e relevância.',
                    trailing: summary.inconsistencies.length > 1
                        ? TextButton.icon(
                            onPressed: _toggleAllFindings,
                            icon: Icon(
                              allExpanded
                                  ? Icons.unfold_less
                                  : Icons.unfold_more,
                              size: 17,
                            ),
                            label: Text(
                              allExpanded ? 'Recolher' : 'Expandir todas',
                            ),
                          )
                        : null,
                  ),
                  const SizedBox(height: 12),
                  for (final inc in summary.inconsistencies) ...[
                    _FindingCard(
                      summary: summary,
                      item: inc,
                      expanded: _expandedFindingIds.contains(inc.id),
                      onToggleExpanded: () => _toggleFinding(inc.id),
                      onCopy: () => _copyToClipboard(
                        context,
                        buildInconsistencyExcerpt(summary, inc),
                        'Achado copiado com amostra de evidências e hashes.',
                      ),
                      onInspect: widget.onOpenDetailed == null
                          ? null
                          : () {
                              final guide = guideForInconsistency(inc);
                              widget.onOpenDetailed!(
                                tabIndex: guide.targetTab,
                                filesPreset: guide.targetFilesPreset,
                              );
                            },
                    ),
                    const SizedBox(height: 12),
                  ],
                ],
              );

        final dossierCard = _CaseDossierCard(
          summary: summary,
          cutoffLocal: cutoffLocal,
          compactPane: useDesktopSplit,
        );

        if (useDesktopSplit) {
          final leftPane = SingleChildScrollView(
            padding: EdgeInsets.symmetric(
              horizontal: layout.pagePadding,
              vertical: 20,
            ),
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 880),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    verdictBanner,
                    const SizedBox(height: 16),
                    metricsStrip,
                    const SizedBox(height: 24),
                    findingsSection,
                    if (!_showSidePane) ...[
                      const SizedBox(height: 16),
                      dossierCard,
                    ],
                  ],
                ),
              ),
            ),
          );

          final rightPane = Material(
            color: cs.surfaceContainerLowest,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                PaneHeaderBar(
                  icon: Icons.checklist_rtl_outlined,
                  title: 'Verificações de consistência',
                  subtitle: alertChecksCount > 0
                      ? '${pluralize(alertChecksCount, 'alerta', 'alertas')} · ${pluralize(okChecksCount, 'conforme', 'conformes')}'
                      : 'Todos os $okChecksCount critérios conformes',
                  trailing: IconButton(
                    tooltip: 'Recolher painel lateral',
                    visualDensity: VisualDensity.compact,
                    icon: const Icon(Icons.last_page, size: 18),
                    onPressed: () => setState(() => _showSidePane = false),
                  ),
                ),
                Expanded(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        for (var i = 0; i < checks.length; i++) ...[
                          if (i > 0) const SizedBox(height: 8),
                          _ConsistencyCheckCard(
                            item: checks[i],
                            denseVertical: true,
                            onTap: widget.onOpenDetailed == null
                                ? null
                                : () => widget.onOpenDetailed!(
                                      tabIndex: checks[i].targetDetailedTab,
                                      filesPreset: checks[i].targetFilesPreset,
                                    ),
                          ),
                        ],
                        const SizedBox(height: 16),
                        dossierCard,
                      ],
                    ),
                  ),
                ),
              ],
            ),
          );

          return AdaptiveResizableSplitPane(
            primaryPane: leftPane,
            secondaryPane: rightPane,
            initialSecondaryWidth: viewport.maxWidth >= 1440 ? 410 : 370,
            minSecondaryWidth: 320,
            maxSecondaryWidth: 500,
            minPrimaryWidth: 540,
            secondaryVisible: _showSidePane,
          );
        }

        return SingleChildScrollView(
          padding: EdgeInsets.symmetric(
            horizontal: layout.pagePadding,
            vertical: layout.isCompact ? 16 : 20,
          ),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 920),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  verdictBanner,
                  const SizedBox(height: 16),
                  metricsStrip,
                  SizedBox(height: layout.sectionGap),
                  SectionHeader(
                    title: 'Verificações de consistência',
                    subtitle: 'Selecione um critério para inspecionar os dados.',
                    trailing: Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        if (alertChecksCount > 0)
                          SemanticBadge(
                            compact: true,
                            label: pluralize(
                                alertChecksCount, 'alerta', 'alertas'),
                            backgroundColor: fc.highContainer,
                            foregroundColor: fc.onHighContainer,
                          ),
                        SemanticBadge(
                          compact: true,
                          label: pluralize(
                              okChecksCount, 'conforme', 'conformes'),
                          backgroundColor: fc.okContainer,
                          foregroundColor: fc.onOkContainer,
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 12),
                  _AdaptiveChecksGrid(
                    checks: checks,
                    onOpenDetailed: widget.onOpenDetailed,
                  ),
                  SizedBox(height: layout.sectionGap),
                  findingsSection,
                  const SizedBox(height: 16),
                  dossierCard,
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}

/// Unified Material 3 metric summary strip with calm typography and subtle dividers.
class _MetricsSummaryStrip extends StatelessWidget {
  final CaseSummary summary;
  final void Function({int tabIndex, FilesFilterPreset? filesPreset})?
      onOpenDetailed;

  const _MetricsSummaryStrip({
    required this.summary,
    this.onOpenDetailed,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    final metrics = [
      (
        label: 'Inversões (M < C)',
        value: '${summary.manipulatedFilesCount}',
        icon: Icons.history_toggle_off,
        valueColor:
            summary.manipulatedFilesCount > 0 ? fc.critical : cs.onSurface,
        onTap: onOpenDetailed == null
            ? null
            : () => onOpenDetailed!(
                  tabIndex: 2,
                  filesPreset: FilesFilterPreset.manipulatedOnly,
                ),
      ),
      (
        label: 'Pós-apreensão',
        value: '${summary.filesAfterCutoffCount}',
        icon: Icons.folder_outlined,
        valueColor: summary.filesAfterCutoffCount > 0 ? fc.high : cs.onSurface,
        onTap: onOpenDetailed == null
            ? null
            : () => onOpenDetailed!(
                  tabIndex: 2,
                  filesPreset: FilesFilterPreset.allAfterCutoff,
                ),
      ),
      (
        label: 'Bancos críticos',
        value: '${summary.importantDatabasesCount}',
        icon: Icons.storage_outlined,
        valueColor:
            summary.importantDatabasesCount > 0 ? fc.medium : cs.onSurface,
        onTap: onOpenDetailed == null
            ? null
            : () => onOpenDetailed!(tabIndex: 3),
      ),
      (
        label: 'Artefatos',
        value: '${summary.totalArtifacts}',
        icon: Icons.forum_outlined,
        valueColor: cs.onSurface,
        onTap: onOpenDetailed == null
            ? null
            : () => onOpenDetailed!(tabIndex: 1),
      ),
    ];

    Widget buildCell(
      ({
        String label,
        String value,
        IconData icon,
        Color valueColor,
        VoidCallback? onTap,
      }) item,
    ) {
      return InkWell(
        onTap: item.onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Icon(item.icon, size: 16, color: cs.onSurfaceVariant),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      item.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.labelMedium?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                item.value,
                style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                      color: item.valueColor,
                      fontFeatures: kTabularFigures,
                    ),
              ),
            ],
          ),
        ),
      );
    }

    return Card(
      clipBehavior: Clip.antiAlias,
      child: LayoutBuilder(
        builder: (context, c) {
          if (c.maxWidth >= 600) {
            return IntrinsicHeight(
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (var i = 0; i < metrics.length; i++) ...[
                    if (i > 0) const VerticalDivider(width: 1),
                    Expanded(child: buildCell(metrics[i])),
                  ],
                ],
              ),
            );
          }

          return Column(
            children: [
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Expanded(child: buildCell(metrics[0])),
                    const VerticalDivider(width: 1),
                    Expanded(child: buildCell(metrics[1])),
                  ],
                ),
              ),
              const Divider(height: 1),
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Expanded(child: buildCell(metrics[2])),
                    const VerticalDivider(width: 1),
                    Expanded(child: buildCell(metrics[3])),
                  ],
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

class _VerdictBanner extends StatelessWidget {
  final CaseVerdict verdict;
  final Color verdictColor;
  final Color verdictBg;
  final Color verdictFg;
  final String device;
  final CaseSummary summary;
  final VoidCallback onCopyPetition;
  final VoidCallback? onOpenDetailed;
  final bool sidePaneCollapsed;
  final VoidCallback? onRestoreSidePane;

  const _VerdictBanner({
    required this.verdict,
    required this.verdictColor,
    required this.verdictBg,
    required this.verdictFg,
    required this.device,
    required this.summary,
    required this.onCopyPetition,
    this.onOpenDetailed,
    this.sidePaneCollapsed = false,
    this.onRestoreSidePane,
  });

  @override
  Widget build(BuildContext context) {
    final meta = summary.meta;

    return Card(
      color: verdictBg,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          final wideHero = c.maxWidth >= 720;
          final pad = c.maxWidth < 480 ? 16.0 : 20.0;

          final narrative = Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SemanticBadge(
                icon: verdict.level == VerdictLevel.clean
                    ? Icons.verified_outlined
                    : Icons.gpp_maybe_outlined,
                label: verdict.badge,
                backgroundColor: verdictColor,
                foregroundColor: Colors.white,
              ),
              const SizedBox(height: 12),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 640),
                child: Text(
                  verdict.headline,
                  style: Theme.of(context).textTheme.titleLarge?.copyWith(
                        fontWeight: FontWeight.w600,
                        color: verdictFg,
                      ),
                ),
              ),
              const SizedBox(height: 4),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 640),
                child: Text(
                  verdict.subheadline,
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: verdictFg.withValues(alpha: 0.9),
                      ),
                ),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 16,
                runSpacing: 6,
                children: [
                  if (device.isNotEmpty)
                    _BannerMetaTag(
                      icon: Icons.smartphone_outlined,
                      text: device,
                      color: verdictFg,
                    ),
                  _BannerMetaTag(
                    icon: Icons.folder_outlined,
                    text: pluralize(
                        meta.totalFilesSeen, 'arquivo lido', 'arquivos lidos'),
                    color: verdictFg,
                  ),
                  if (meta.examinerName.trim().isNotEmpty)
                    _BannerMetaTag(
                      icon: Icons.badge_outlined,
                      text: 'Examinador: ${meta.examinerName}',
                      color: verdictFg,
                    ),
                ],
              ),
            ],
          );

          final primaryBtn = FilledButton.icon(
            onPressed: onCopyPetition,
            icon: const Icon(Icons.copy_all_outlined, size: 17),
            label: const Text('Copiar resumo para petição'),
          );

          final secondaryBtn = onOpenDetailed == null
              ? null
              : OutlinedButton.icon(
                  style: OutlinedButton.styleFrom(
                    foregroundColor: verdictFg,
                    side: BorderSide(color: verdictFg.withValues(alpha: 0.35)),
                  ),
                  onPressed: onOpenDetailed,
                  icon: const Icon(Icons.biotech_outlined, size: 17),
                  label: const Text('Abrir Análise Pericial'),
                );

          final restorePaneBtn = sidePaneCollapsed && onRestoreSidePane != null
              ? TextButton.icon(
                  style: TextButton.styleFrom(foregroundColor: verdictFg),
                  onPressed: onRestoreSidePane,
                  icon: const Icon(Icons.checklist_rtl_outlined, size: 16),
                  label: const Text('Mostrar verificações'),
                )
              : null;

          return Padding(
            padding: EdgeInsets.all(pad),
            child: wideHero
                ? Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      Expanded(child: narrative),
                      const SizedBox(width: 24),
                      SizedBox(
                        width: 248,
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            primaryBtn,
                            if (secondaryBtn != null) ...[
                              const SizedBox(height: 8),
                              secondaryBtn,
                            ],
                            if (restorePaneBtn != null) ...[
                              const SizedBox(height: 6),
                              restorePaneBtn,
                            ],
                          ],
                        ),
                      ),
                    ],
                  )
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      narrative,
                      const SizedBox(height: 16),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          primaryBtn,
                          ?secondaryBtn,
                          ?restorePaneBtn,
                        ],
                      ),
                    ],
                  ),
          );
        },
      ),
    );
  }
}

class _AdaptiveChecksGrid extends StatelessWidget {
  final List<ConsistencyCheckItem> checks;
  final void Function({int tabIndex, FilesFilterPreset? filesPreset})?
      onOpenDetailed;

  const _AdaptiveChecksGrid({
    required this.checks,
    this.onOpenDetailed,
  });

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final cols = constraints.maxWidth >= 820
            ? 3
            : constraints.maxWidth >= 520
                ? 2
                : 1;
        const spacing = 10.0;

        final rows = <Widget>[];
        for (var i = 0; i < checks.length; i += cols) {
          final slice = checks.sublist(
            i,
            i + cols > checks.length ? checks.length : i + cols,
          );
          rows.add(
            Padding(
              padding: EdgeInsets.only(
                bottom: i + cols < checks.length ? spacing : 0,
              ),
              child: IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    for (var j = 0; j < cols; j++) ...[
                      if (j > 0) const SizedBox(width: spacing),
                      Expanded(
                        child: j < slice.length
                            ? _ConsistencyCheckCard(
                                item: slice[j],
                                onTap: onOpenDetailed == null
                                    ? null
                                    : () => onOpenDetailed!(
                                          tabIndex: slice[j].targetDetailedTab,
                                          filesPreset:
                                              slice[j].targetFilesPreset,
                                        ),
                              )
                            : const SizedBox.shrink(),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          );
        }

        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: rows,
        );
      },
    );
  }
}

class _BannerMetaTag extends StatelessWidget {
  final IconData icon;
  final String text;
  final Color color;

  const _BannerMetaTag({
    required this.icon,
    required this.text,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 15, color: color.withValues(alpha: 0.82)),
        const SizedBox(width: 5),
        Flexible(
          child: Text(
            text,
            style: Theme.of(context).textTheme.labelMedium?.copyWith(
                  color: color.withValues(alpha: 0.9),
                  fontFeatures: kTabularFigures,
                ),
          ),
        ),
      ],
    );
  }
}

class _ConsistencyCheckCard extends StatelessWidget {
  final ConsistencyCheckItem item;
  final VoidCallback? onTap;
  final bool denseVertical;

  const _ConsistencyCheckCard({
    required this.item,
    this.onTap,
    this.denseVertical = false,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    late final Color accent;
    late final Color badgeBg;
    late final Color badgeFg;
    late final IconData icon;

    switch (item.status) {
      case CheckStatus.failedCritical:
        accent = fc.critical;
        badgeBg = fc.criticalContainer;
        badgeFg = fc.onCriticalContainer;
        icon = Icons.error_outline;
      case CheckStatus.failedHigh:
        accent = fc.high;
        badgeBg = fc.highContainer;
        badgeFg = fc.onHighContainer;
        icon = Icons.warning_amber_rounded;
      case CheckStatus.warning:
        accent = fc.medium;
        badgeBg = fc.mediumContainer;
        badgeFg = fc.onMediumContainer;
        icon = Icons.info_outline;
      case CheckStatus.passed:
        accent = fc.ok;
        badgeBg = fc.okContainer;
        badgeFg = fc.onOkContainer;
        icon = Icons.check_circle_outline;
      case CheckStatus.info:
        accent = cs.onSurfaceVariant;
        badgeBg = cs.surfaceContainerHigh;
        badgeFg = cs.onSurfaceVariant;
        icon = Icons.verified_user_outlined;
    }

    return Card(
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: EdgeInsets.all(denseVertical ? 12 : 14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(icon, size: 17, color: accent),
                  const SizedBox(width: 8),
                  SemanticBadge(
                    compact: true,
                    label: item.statusLabel,
                    backgroundColor: badgeBg,
                    foregroundColor: badgeFg,
                  ),
                  const Spacer(),
                  if (item.count > 0)
                    Text(
                      '${item.count}',
                      style: Theme.of(context).textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.w600,
                            color: accent,
                            fontFeatures: kTabularFigures,
                          ),
                    ),
                  if (onTap != null) ...[
                    const SizedBox(width: 2),
                    Icon(
                      Icons.chevron_right,
                      size: 18,
                      color: cs.onSurfaceVariant,
                    ),
                  ],
                ],
              ),
              SizedBox(height: denseVertical ? 6 : 8),
              Text(
                item.title,
                style: Theme.of(context).textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
              const SizedBox(height: 3),
              Text(
                item.detail,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: cs.onSurfaceVariant,
                    ),
                maxLines: denseVertical ? 2 : 3,
                overflow: TextOverflow.ellipsis,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Expandable finding card using clean Material 3 dividers without nested boxes.
class _FindingCard extends StatefulWidget {
  final CaseSummary summary;
  final InconsistencyItem item;
  final bool expanded;
  final VoidCallback onToggleExpanded;
  final VoidCallback onCopy;
  final VoidCallback? onInspect;

  const _FindingCard({
    required this.summary,
    required this.item,
    required this.expanded,
    required this.onToggleExpanded,
    required this.onCopy,
    this.onInspect,
  });

  @override
  State<_FindingCard> createState() => _FindingCardState();
}

class _FindingCardState extends State<_FindingCard> {
  bool _showAllSamples = false;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final item = widget.item;
    final guide = guideForInconsistency(item);
    final tz = widget.summary.meta.timezoneOffset;

    final sevBg = fc.containerForSeverity(item.severity);
    final sevFg = fc.onContainerForSeverity(item.severity);

    const maxInitial = 2;
    final visibleSamples = _showAllSamples
        ? item.sampleEvidence.take(8).toList()
        : item.sampleEvidence.take(maxInitial).toList();
    final hiddenSampleCount =
        (item.sampleEvidence.length.clamp(0, 8)) - visibleSamples.length;

    return Card(
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          InkWell(
            onTap: widget.onToggleExpanded,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            SemanticBadge(
                              compact: true,
                              label: item.severityLabel,
                              backgroundColor: sevBg,
                              foregroundColor: sevFg,
                            ),
                            const SizedBox(width: 8),
                            Flexible(
                              child: Text(
                                pluralize(
                                  item.totalCount,
                                  'ocorrência',
                                  'ocorrências',
                                ),
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context)
                                    .textTheme
                                    .labelMedium
                                    ?.copyWith(
                                      color: cs.onSurfaceVariant,
                                      fontFeatures: kTabularFigures,
                                    ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Text(
                          guide.plainTitle,
                          style: Theme.of(context)
                              .textTheme
                              .titleMedium
                              ?.copyWith(fontWeight: FontWeight.w600),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          item.summary,
                          maxLines: widget.expanded ? 4 : 2,
                          overflow: TextOverflow.ellipsis,
                          style:
                              Theme.of(context).textTheme.bodySmall?.copyWith(
                                    color: cs.onSurfaceVariant,
                                  ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  AnimatedRotation(
                    turns: widget.expanded ? 0.5 : 0.0,
                    duration: AdaptiveMetrics.motion(context, 180),
                    child: Icon(
                      Icons.expand_more,
                      color: cs.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ),
          AnimatedCrossFade(
            duration: AdaptiveMetrics.motion(context, 180),
            crossFadeState: widget.expanded
                ? CrossFadeState.showSecond
                : CrossFadeState.showFirst,
            firstChild: const SizedBox.shrink(),
            secondChild: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Divider(height: 1),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 14, 16, 16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      ConstrainedBox(
                        constraints: const BoxConstraints(maxWidth: 700),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Relevância jurídica e pericial',
                              style: Theme.of(context)
                                  .textTheme
                                  .labelMedium
                                  ?.copyWith(
                                    fontWeight: FontWeight.w600,
                                    color: cs.primary,
                                  ),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              guide.whyItMatters,
                              style: Theme.of(context).textTheme.bodySmall,
                            ),
                          ],
                        ),
                      ),
                      if (visibleSamples.isNotEmpty) ...[
                        const SizedBox(height: 14),
                        const Divider(height: 1),
                        const SizedBox(height: 10),
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                'Exemplos registrados (${visibleSamples.length} de ${item.totalCount})',
                                style: Theme.of(context)
                                    .textTheme
                                    .labelMedium
                                    ?.copyWith(
                                      fontWeight: FontWeight.w600,
                                      color: cs.onSurfaceVariant,
                                      fontFeatures: kTabularFigures,
                                    ),
                              ),
                            ),
                            if (item.sampleEvidence.length > maxInitial)
                              TextButton(
                                onPressed: () => setState(
                                  () => _showAllSamples = !_showAllSamples,
                                ),
                                child: Text(
                                  _showAllSamples
                                      ? 'Mostrar menos'
                                      : 'Ver mais $hiddenSampleCount',
                                ),
                              ),
                          ],
                        ),
                        for (var i = 0; i < visibleSamples.length; i++) ...[
                          if (i > 0) const Divider(height: 1),
                          _EvidencePreviewRow(
                            evidence: visibleSamples[i],
                            timezoneOffset: tz,
                          ),
                        ],
                      ],
                      const SizedBox(height: 14),
                      Wrap(
                        spacing: 10,
                        runSpacing: 8,
                        children: [
                          OutlinedButton.icon(
                            onPressed: widget.onCopy,
                            icon: const Icon(Icons.copy_outlined, size: 16),
                            label: const Text('Copiar achado'),
                          ),
                          if (widget.onInspect != null)
                            FilledButton.tonalIcon(
                              onPressed: widget.onInspect,
                              icon: const Icon(Icons.arrow_forward, size: 16),
                              label: Text(guide.drillDownLabel),
                            ),
                        ],
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _CaseDossierCard extends StatelessWidget {
  final CaseSummary summary;
  final String cutoffLocal;
  final bool compactPane;

  const _CaseDossierCard({
    required this.summary,
    required this.cutoffLocal,
    required this.compactPane,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final meta = summary.meta;
    return Card(
      clipBehavior: Clip.antiAlias,
      child: ExpansionTile(
        initiallyExpanded: false,
        leading: Icon(Icons.assignment_outlined,
            color: cs.onSurfaceVariant, size: 20),
        title: Text(
          'Ficha do caso e custódia',
          style: Theme.of(context).textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.w600,
              ),
        ),
        subtitle: Text(
          'Examinador: ${meta.examinerName.isEmpty ? "Não informado" : meta.examinerName} · '
          '${pluralize(summary.extractions.length, 'extração', 'extrações')}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                color: cs.onSurfaceVariant,
              ),
        ),
        childrenPadding: EdgeInsets.fromLTRB(
          compactPane ? 14 : 18,
          0,
          compactPane ? 14 : 18,
          compactPane ? 14 : 18,
        ),
        children: [
          const Divider(height: 1),
          const SizedBox(height: 12),
          _AdaptiveMetaGrid(
            fields: [
              ('Cliente / Parte', meta.clientName),
              ('Caso / Processo', meta.caseLabel),
              ('Examinador (UFDR)', meta.examinerName),
              ('Nº do caso (XML)', meta.caseNumber),
              ('Nome do caso (XML)', meta.caseName),
              ('Local', meta.caseLocation),
              ('Nº da evidência', meta.evidenceNumber),
              ('Projeto', meta.projectName),
              ('Versão do relatório', meta.reportVersion),
              ('Varredura de malware', meta.malwareScanPerformed),
              ('Corte temporal (apreensão)', '$cutoffLocal\nUTC: ${meta.cutoffUtc}'),
              ('Análise (UTC)', meta.analysisTimestampUtc),
              (
                'Validação de checksum',
                translateChecksumStatus(meta.checksumStatus),
              ),
              (
                'Arquivo XML',
                '${meta.xmlFilename} (${formatFileSize(meta.xmlSizeBytes)})',
              ),
            ],
          ),
          if (summary.extractions.isNotEmpty) ...[
            const SizedBox(height: 14),
            const Divider(height: 1),
            const SizedBox(height: 10),
            Align(
              alignment: Alignment.centerLeft,
              child: Text(
                'Extrações registradas (${summary.extractions.length})',
                style: Theme.of(context)
                    .textTheme
                    .labelLarge
                    ?.copyWith(fontWeight: FontWeight.w600),
              ),
            ),
            const SizedBox(height: 6),
            for (final ext in summary.extractions) _ExtractionTile(ext: ext),
          ],
        ],
      ),
    );
  }
}

class _AdaptiveMetaGrid extends StatelessWidget {
  final List<(String, String)> fields;

  const _AdaptiveMetaGrid({required this.fields});

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, c) {
        final cols = c.maxWidth >= 820
            ? 4
            : c.maxWidth >= 560
                ? 3
                : c.maxWidth >= 290
                    ? 2
                    : 1;
        const spacing = 14.0;
        final itemWidth = (c.maxWidth - spacing * (cols - 1)) / cols;

        return Wrap(
          spacing: spacing,
          runSpacing: 10,
          children: [
            for (final f in fields)
              SizedBox(
                width: itemWidth,
                child: _MetaField(f.$1, f.$2),
              ),
          ],
        );
      },
    );
  }
}

class _EvidencePreviewRow extends StatelessWidget {
  final dynamic evidence;
  final String timezoneOffset;

  const _EvidencePreviewRow({
    required this.evidence,
    required this.timezoneOffset,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    if (evidence is Map<String, dynamic>) {
      if (evidence.containsKey('file_name')) {
        final fileName = evidence['file_name']?.toString() ?? 'arquivo';
        final path =
            (evidence['logical_path'] ?? evidence['physical_path'] ?? '—')
                .toString();
        final createdUtc = evidence['created_utc']?.toString() ?? '';
        final modifiedUtc = evidence['modified_utc']?.toString() ?? '';
        final tag = evidence['tag']?.toString() ?? '';
        final delta = formatTimeInversionDelta(createdUtc, modifiedUtc);

        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        Icons.insert_drive_file_outlined,
                        size: 15,
                        color: cs.onSurfaceVariant,
                      ),
                      const SizedBox(width: 6),
                      Flexible(
                        child: Text(
                          fileName,
                          style:
                              Theme.of(context).textTheme.bodySmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                          overflow: TextOverflow.ellipsis,
                        ),
                      ),
                    ],
                  ),
                  if (delta.isNotEmpty)
                    SemanticBadge(
                      compact: true,
                      label: delta,
                      backgroundColor: fc.criticalContainer,
                      foregroundColor: fc.onCriticalContainer,
                    )
                  else if (tag.isNotEmpty)
                    Text(
                      tag,
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                    ),
                ],
              ),
              const SizedBox(height: 3),
              Text(
                path,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: cs.onSurfaceVariant,
                      fontFamily: 'Consolas',
                      fontSize: 11.5,
                    ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              const SizedBox(height: 3),
              Text(
                'Criação: ${formatLocalTimestamp(createdUtc, timezoneOffset, includeSeconds: true)} · '
                'Modificação: ${formatLocalTimestamp(modifiedUtc, timezoneOffset, includeSeconds: true)}',
                style: Theme.of(context).textTheme.labelSmall?.copyWith(
                      color: cs.onSurfaceVariant,
                      fontFeatures: kTabularFigures,
                    ),
              ),
            ],
          ),
        );
      }

      final code = evidence['code']?.toString() ?? 'Alerta';
      final detail = evidence['detail']?.toString() ?? evidence.toString();
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(Icons.info_outline, size: 16, color: cs.onSurfaceVariant),
            const SizedBox(width: 8),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    translateMetadataAlertCode(code),
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    detail,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: cs.onSurfaceVariant,
                        ),
                  ),
                ],
              ),
            ),
          ],
        ),
      );
    }

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Text(evidence.toString()),
    );
  }
}

class _MetaField extends StatelessWidget {
  final String label;
  final String value;

  const _MetaField(this.label, this.value);

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: Theme.of(context).textTheme.labelSmall?.copyWith(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
        ),
        const SizedBox(height: 2),
        SelectableText(
          value.trim().isEmpty ? '—' : value.trim(),
          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                fontWeight: FontWeight.w500,
              ),
        ),
      ],
    );
  }
}

class _ExtractionTile extends StatelessWidget {
  final ExtractionInfo ext;

  const _ExtractionTile({required this.ext});

  String _findMeta(List<String> keys) {
    for (final k in keys) {
      for (final entry in ext.metadata.entries) {
        if (entry.key.toLowerCase() == k.toLowerCase()) {
          final v = entry.value;
          if (v is List) return v.join(', ');
          return v.toString();
        }
      }
    }
    return '';
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final imei = _findMeta(['IMEI', 'IMEI1', 'DeviceInfoIMEI']);
    final serial =
        _findMeta(['SerialNumber', 'Serial', 'DeviceInfoSerialNumber']);
    final details = [
      ext.translatedType,
      if (ext.fullName.isNotEmpty)
        ext.fullName
      else if (ext.deviceName.isNotEmpty)
        ext.deviceName,
      if (imei.isNotEmpty) 'IMEI: $imei',
      if (serial.isNotEmpty) 'Serial: $serial',
      if (ext.integrity.isNotEmpty) 'UFDIntegrity: ${ext.integrity}',
    ].join(' · ');

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.smartphone_outlined, size: 18, color: cs.onSurfaceVariant),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  ext.name.isNotEmpty ? ext.name : 'Extração #${ext.id}',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                ),
                const SizedBox(height: 2),
                SelectableText(
                  details,
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: cs.onSurfaceVariant,
                      ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
