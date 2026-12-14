import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../services/case_db.dart';
import '../utils/forensic_helpers.dart';
import 'adaptive_layout.dart';
import 'app_theme.dart';

/// Bounded 3-page window cache (~600 items max in RAM) for virtualized SQLite pagination.
class PagedWindowCache<T> {
  final int pageSize;
  final int maxPages;
  final Future<PageResult<T>> Function(int limit, int offset) fetcher;

  final Map<int, List<T>> _pages = {};
  final List<int> _lru = [];
  final Set<int> _inFlight = {};
  int totalCount = 0;
  bool initialized = false;

  PagedWindowCache({
    this.pageSize = 200,
    this.maxPages = 3,
    required this.fetcher,
  });

  void reset() {
    _pages.clear();
    _lru.clear();
    _inFlight.clear();
    totalCount = 0;
    initialized = false;
  }

  T? getItem(int index, VoidCallback onPageLoaded) {
    final page = index ~/ pageSize;
    final offsetInPage = index % pageSize;
    final cached = _pages[page];
    if (cached != null) {
      _touch(page);
      return offsetInPage < cached.length ? cached[offsetInPage] : null;
    }
    if (!_inFlight.contains(page)) {
      _loadPage(page, onPageLoaded);
    }
    return null;
  }

  Future<void> loadInitial(VoidCallback onLoaded) async {
    reset();
    await _loadPage(0, onLoaded);
  }

  Future<void> _loadPage(int page, VoidCallback onLoaded) async {
    if (_inFlight.contains(page)) return;
    _inFlight.add(page);
    try {
      final res = await fetcher(pageSize, page * pageSize);
      totalCount = res.totalCount;
      initialized = true;
      _pages[page] = res.items;
      _touch(page);
      while (_lru.length > maxPages) {
        final evict = _lru.removeAt(0);
        _pages.remove(evict);
      }
      onLoaded();
    } finally {
      _inFlight.remove(page);
    }
  }

  void _touch(int page) {
    _lru.remove(page);
    _lru.add(page);
  }
}

class DetailedView extends StatefulWidget {
  final CaseSummary summary;
  final CaseDbClient dbClient;
  final int initialTabIndex;
  final FilesFilterPreset filesFilterPreset;
  final int filesFilterPresetRevision;
  final ValueChanged<int>? onTabChanged;
  final VoidCallback? onBackToTriage;

  const DetailedView({
    super.key,
    required this.summary,
    required this.dbClient,
    this.initialTabIndex = 0,
    this.filesFilterPreset = FilesFilterPreset.allAfterCutoff,
    this.filesFilterPresetRevision = 0,
    this.onTabChanged,
    this.onBackToTriage,
  });

  @override
  State<DetailedView> createState() => _DetailedViewState();
}

class _DetailedViewState extends State<DetailedView>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController;
  late int _activeIndex;
  late FilesFilterPreset _activeFilesPreset;
  late int _activeFilesPresetRev;
  bool _railCollapsed = false;

  @override
  void initState() {
    super.initState();
    _activeIndex = widget.initialTabIndex.clamp(0, 4);
    _activeFilesPreset = widget.filesFilterPreset;
    _activeFilesPresetRev = widget.filesFilterPresetRevision;
    _tabController = TabController(
      length: 5,
      vsync: this,
      initialIndex: _activeIndex,
    );
    _tabController.addListener(() {
      if (!_tabController.indexIsChanging &&
          _activeIndex != _tabController.index) {
        setState(() => _activeIndex = _tabController.index);
        widget.onTabChanged?.call(_activeIndex);
      }
    });
  }

  @override
  void didUpdateWidget(covariant DetailedView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final target = widget.initialTabIndex.clamp(0, 4);
    if (widget.initialTabIndex != oldWidget.initialTabIndex &&
        _activeIndex != target) {
      _activeIndex = target;
      if (_tabController.index != target) {
        _tabController.index = target;
      }
    }
    if (widget.filesFilterPresetRevision !=
        oldWidget.filesFilterPresetRevision) {
      setState(() {
        _activeFilesPreset = widget.filesFilterPreset;
        _activeFilesPresetRev = widget.filesFilterPresetRevision;
      });
    }
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

  void _selectTab(int index, {FilesFilterPreset? filesPreset}) {
    final clamped = index.clamp(0, 4);
    setState(() {
      _activeIndex = clamped;
      if (_tabController.index != clamped) {
        _tabController.index = clamped;
      }
      if (filesPreset != null) {
        _activeFilesPreset = filesPreset;
        _activeFilesPresetRev++;
      }
    });
    widget.onTabChanged?.call(clamped);
  }

  Widget _buildActiveWorkspace(CaseSummary s) {
    switch (_activeIndex) {
      case 0:
        return _InconsistenciesTab(
          key: const ValueKey('tab-inconsistencies'),
          summary: s,
          onJumpToTab: (idx, {filesPreset}) =>
              _selectTab(idx, filesPreset: filesPreset),
        );
      case 1:
        return _DecodedArtifactsTab(
          key: const ValueKey('tab-artifacts'),
          summary: s,
          dbClient: widget.dbClient,
        );
      case 2:
        return _FilesTab(
          key: const ValueKey('tab-files'),
          summary: s,
          dbClient: widget.dbClient,
          filterPreset: _activeFilesPreset,
          filterPresetRevision: _activeFilesPresetRev,
        );
      case 3:
        return _ImportantDatabasesTab(
          key: const ValueKey('tab-dbs'),
          summary: s,
          dbClient: widget.dbClient,
        );
      default:
        return _ImagesAndMetaTab(
          key: const ValueKey('tab-images-meta'),
          summary: s,
          dbClient: widget.dbClient,
        );
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.summary;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    final destinations = [
      (
        icon: Icons.gpp_maybe_outlined,
        selectedIcon: Icons.gpp_maybe,
        label: 'Inconsistências',
        count: s.inconsistencies.length as int?,
        alert: s.inconsistencies.isNotEmpty,
      ),
      (
        icon: Icons.forum_outlined,
        selectedIcon: Icons.forum,
        label: 'Artefatos',
        count: s.totalArtifacts as int?,
        alert: false,
      ),
      (
        icon: Icons.folder_outlined,
        selectedIcon: Icons.folder,
        label: 'Arquivos',
        count: s.totalFilesRetainedCount as int?,
        alert: s.manipulatedFilesCount > 0,
      ),
      (
        icon: Icons.storage_outlined,
        selectedIcon: Icons.storage,
        label: 'Bancos do Aparelho',
        count: s.importantDatabasesCount as int?,
        alert: s.importantDatabasesCount > 0,
      ),
      (
        icon: Icons.perm_media_outlined,
        selectedIcon: Icons.perm_media,
        label: 'Imagens e Metadados',
        count: null as int?,
        alert: false,
      ),
    ];

    return LayoutBuilder(
      builder: (context, constraints) {
        final useVerticalRail = constraints.maxWidth >= 1120;

        // Native Material 3 NavigationRail on wide desktop screens
        if (useVerticalRail) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              NavigationRail(
                extended: !_railCollapsed,
                minWidth: 72,
                minExtendedWidth: 236,
                selectedIndex: _activeIndex,
                onDestinationSelected: _selectTab,
                leading: Padding(
                  padding: const EdgeInsets.only(top: 4, bottom: 8),
                  child: Align(
                    alignment: _railCollapsed
                        ? Alignment.center
                        : Alignment.centerRight,
                    child: IconButton(
                      tooltip: _railCollapsed
                          ? 'Expandir navegação'
                          : 'Recolher navegação',
                      icon: Icon(
                        _railCollapsed
                            ? Icons.menu_open
                            : Icons.chevron_left,
                      ),
                      onPressed: () =>
                          setState(() => _railCollapsed = !_railCollapsed),
                    ),
                  ),
                ),
                trailing: widget.onBackToTriage == null
                    ? null
                    : Expanded(
                        child: Align(
                          alignment: Alignment.bottomCenter,
                          child: Padding(
                            padding: const EdgeInsets.only(bottom: 12),
                            child: _railCollapsed
                                ? IconButton(
                                    tooltip: 'Voltar à Triagem',
                                    onPressed: widget.onBackToTriage,
                                    icon: const Icon(Icons.arrow_back),
                                  )
                                : TextButton.icon(
                                    onPressed: widget.onBackToTriage,
                                    icon:
                                        const Icon(Icons.arrow_back, size: 18),
                                    label: const Text('Voltar à Triagem'),
                                  ),
                          ),
                        ),
                      ),
                destinations: [
                  for (final d in destinations)
                    NavigationRailDestination(
                      icon: Badge(
                        isLabelVisible:
                            _railCollapsed && d.count != null && d.count! > 0,
                        backgroundColor: d.alert ? fc.critical : cs.primary,
                        label: Text(
                          (d.count ?? 0) > 99 ? '99+' : '${d.count ?? 0}',
                        ),
                        child: Icon(d.icon),
                      ),
                      selectedIcon: Badge(
                        isLabelVisible:
                            _railCollapsed && d.count != null && d.count! > 0,
                        backgroundColor: d.alert ? fc.critical : cs.primary,
                        label: Text(
                          (d.count ?? 0) > 99 ? '99+' : '${d.count ?? 0}',
                        ),
                        child: Icon(d.selectedIcon),
                      ),
                      label: Text(
                        d.count != null ? '${d.label} (${d.count})' : d.label,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                ],
              ),
              const VerticalDivider(width: 1),
              Expanded(child: _buildActiveWorkspace(s)),
            ],
          );
        }

        // Standard Material 3 horizontal TabBar on medium/compact screens
        final compact = constraints.maxWidth < 580;
        return Column(
          children: [
            Material(
              color: cs.surfaceContainerLowest,
              child: Row(
                children: [
                  Expanded(
                    child: TabBar(
                      controller: _tabController,
                      isScrollable: true,
                      tabAlignment: TabAlignment.start,
                      onTap: (i) => _selectTab(i),
                      tabs: [
                        for (final d in destinations)
                          Tab(
                            text: d.count != null
                                ? '${d.label} (${d.count})'
                                : d.label,
                          ),
                      ],
                    ),
                  ),
                  if (widget.onBackToTriage != null) ...[
                    const SizedBox(width: 6),
                    if (compact)
                      IconButton(
                        tooltip: 'Voltar à Triagem',
                        onPressed: widget.onBackToTriage,
                        icon: const Icon(Icons.arrow_back, size: 18),
                      )
                    else
                      TextButton.icon(
                        onPressed: widget.onBackToTriage,
                        icon: const Icon(Icons.arrow_back, size: 16),
                        label: const Text('Voltar à Triagem'),
                      ),
                    const SizedBox(width: 8),
                  ],
                ],
              ),
            ),
            const Divider(height: 1),
            Expanded(child: _buildActiveWorkspace(s)),
          ],
        );
      },
    );
  }
}

// =========================================================================
// Tab 1: Inconsistencies
// =========================================================================

class _InconsistenciesTab extends StatefulWidget {
  final CaseSummary summary;
  final void Function(int tabIndex, {FilesFilterPreset? filesPreset})
      onJumpToTab;

  const _InconsistenciesTab({
    super.key,
    required this.summary,
    required this.onJumpToTab,
  });

  @override
  State<_InconsistenciesTab> createState() => _InconsistenciesTabState();
}

class _InconsistenciesTabState extends State<_InconsistenciesTab> {
  int _selectedIdx = 0;

  @override
  Widget build(BuildContext context) {
    final inconsistencies = widget.summary.inconsistencies;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final tz = widget.summary.meta.timezoneOffset;

    if (inconsistencies.isEmpty) {
      return ForensicEmptyState(
        icon: Icons.verified_outlined,
        iconColor: fc.ok,
        title: 'Nenhuma inconsistência automática detectada neste caso',
        description:
            'Você pode auditar artefatos, arquivos, bancos do aparelho e metadados nas demais seções.',
      );
    }

    final safeIdx = _selectedIdx.clamp(0, inconsistencies.length - 1);

    return LayoutBuilder(
      builder: (context, constraints) {
        final useMasterDetail = constraints.maxWidth >= 880;

        if (useMasterDetail) {
          final selected = inconsistencies[safeIdx];
          final guide = guideForInconsistency(selected);
          final sevBg = fc.containerForSeverity(selected.severity);
          final sevFg = fc.onContainerForSeverity(selected.severity);

          final masterList = Material(
            color: cs.surfaceContainerLowest,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                PaneHeaderBar(
                  icon: Icons.gpp_maybe_outlined,
                  title: 'Inconsistências (${inconsistencies.length})',
                  subtitle: 'Selecione para auditar evidências',
                ),
                Expanded(
                  child: ListView.separated(
                    padding: const EdgeInsets.all(8),
                    itemCount: inconsistencies.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 4),
                    itemBuilder: (context, idx) {
                      final inc = inconsistencies[idx];
                      final isSel = idx == safeIdx;
                      final bg = fc.containerForSeverity(inc.severity);
                      final fg = fc.onContainerForSeverity(inc.severity);
                      return ListTile(
                        selected: isSel,
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 6,
                        ),
                        title: Row(
                          children: [
                            SemanticBadge(
                              compact: true,
                              label: inc.severityLabel,
                              backgroundColor: bg,
                              foregroundColor: fg,
                            ),
                            const Spacer(),
                            Text(
                              '${inc.totalCount}',
                              style: Theme.of(context)
                                  .textTheme
                                  .labelMedium
                                  ?.copyWith(
                                    color: cs.onSurfaceVariant,
                                    fontFeatures: kTabularFigures,
                                  ),
                            ),
                          ],
                        ),
                        subtitle: Padding(
                          padding: const EdgeInsets.only(top: 6),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                translateInconsistencyCategory(inc.category),
                                style: Theme.of(context)
                                    .textTheme
                                    .titleSmall
                                    ?.copyWith(fontWeight: FontWeight.w600),
                              ),
                              const SizedBox(height: 2),
                              Text(
                                inc.summary,
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context)
                                    .textTheme
                                    .bodySmall
                                    ?.copyWith(color: cs.onSurfaceVariant),
                              ),
                            ],
                          ),
                        ),
                        onTap: () => setState(() => _selectedIdx = idx),
                      );
                    },
                  ),
                ),
              ],
            ),
          );

          final detailPane = SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 880),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Card(
                      child: Padding(
                        padding: const EdgeInsets.all(20),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 10,
                              runSpacing: 6,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                SemanticBadge(
                                  compact: true,
                                  label: selected.severityLabel,
                                  backgroundColor: sevBg,
                                  foregroundColor: sevFg,
                                ),
                                Text(
                                  '${translateInconsistencyCategory(selected.category)} · '
                                  '${pluralize(selected.totalCount, 'ocorrência', 'ocorrências')}',
                                  style: Theme.of(context)
                                      .textTheme
                                      .labelMedium
                                      ?.copyWith(
                                        color: cs.onSurfaceVariant,
                                        fontFeatures: kTabularFigures,
                                      ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 10),
                            Text(
                              selected.summary,
                              style: Theme.of(context)
                                  .textTheme
                                  .titleMedium
                                  ?.copyWith(fontWeight: FontWeight.w600),
                            ),
                            const SizedBox(height: 4),
                            Text(
                              selected.description,
                              style: Theme.of(context)
                                  .textTheme
                                  .bodySmall
                                  ?.copyWith(color: cs.onSurfaceVariant),
                            ),
                            const SizedBox(height: 16),
                            const Divider(height: 1),
                            const SizedBox(height: 12),
                            Text(
                              'Critérios sugeridos para verificação pericial',
                              style: Theme.of(context)
                                  .textTheme
                                  .labelMedium
                                  ?.copyWith(
                                    fontWeight: FontWeight.w600,
                                    color: cs.primary,
                                  ),
                            ),
                            const SizedBox(height: 8),
                            for (final check in guide.expertChecks)
                              Padding(
                                padding: const EdgeInsets.only(bottom: 4),
                                child: Row(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      '• ',
                                      style: TextStyle(
                                        color: cs.primary,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    Expanded(
                                      child: Text(
                                        check,
                                        style: Theme.of(context)
                                            .textTheme
                                            .bodySmall,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            const SizedBox(height: 14),
                            Wrap(
                              spacing: 10,
                              runSpacing: 8,
                              children: [
                                OutlinedButton.icon(
                                  onPressed: () {
                                    Clipboard.setData(
                                      ClipboardData(
                                        text: buildInconsistencyExcerpt(
                                          widget.summary,
                                          selected,
                                        ),
                                      ),
                                    );
                                    ScaffoldMessenger.of(context)
                                      ..hideCurrentSnackBar()
                                      ..showSnackBar(
                                        const SnackBar(
                                          behavior: SnackBarBehavior.floating,
                                          content: Text(
                                            'Achado técnico copiado.',
                                          ),
                                          duration: Duration(seconds: 2),
                                        ),
                                      );
                                  },
                                  icon: const Icon(
                                    Icons.copy_outlined,
                                    size: 16,
                                  ),
                                  label: const Text('Copiar achado'),
                                ),
                                if (guide.targetTab != 0)
                                  FilledButton.tonalIcon(
                                    onPressed: () => widget.onJumpToTab(
                                      guide.targetTab,
                                      filesPreset: guide.targetFilesPreset,
                                    ),
                                    icon: const Icon(
                                      Icons.open_in_new,
                                      size: 16,
                                    ),
                                    label: Text(guide.drillDownLabel),
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    Card(
                      clipBehavior: Clip.antiAlias,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          PaneHeaderBar(
                            icon: Icons.fact_check_outlined,
                            title:
                                'Amostra de evidências (${selected.sampleEvidence.length} de ${selected.totalCount})',
                          ),
                          if (selected.sampleEvidence.isEmpty)
                            const ListTile(
                              title: Text('Sem evidências anexadas.'),
                            )
                          else
                            for (var i = 0;
                                i < selected.sampleEvidence.length;
                                i++) ...[
                              if (i > 0) const Divider(height: 1),
                              _TechnicalEvidenceTile(
                                evidence: selected.sampleEvidence[i],
                                timezoneOffset: tz,
                              ),
                            ],
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ),
          );

          return AdaptiveResizableSplitPane(
            secondaryOnLeft: true,
            secondaryPane: masterList,
            primaryPane: detailPane,
            initialSecondaryWidth: 340,
            minSecondaryWidth: 270,
            maxSecondaryWidth: 460,
            minPrimaryWidth: 460,
          );
        }

        final layout = AdaptiveMetrics.fromWidth(
          constraints.maxWidth,
          height: constraints.maxHeight,
        );
        return ListView.builder(
          padding: EdgeInsets.symmetric(
            horizontal: layout.pagePadding,
            vertical: 14,
          ),
          itemCount: inconsistencies.length,
          itemBuilder: (context, idx) {
            final inc = inconsistencies[idx];
            final guide = guideForInconsistency(inc);
            final sevBg = fc.containerForSeverity(inc.severity);
            final sevFg = fc.onContainerForSeverity(inc.severity);

            return Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: Card(
                clipBehavior: Clip.antiAlias,
                child: ExpansionTile(
                  initiallyExpanded: idx == 0,
                  leading: SemanticBadge(
                    compact: true,
                    label: inc.severityLabel,
                    backgroundColor: sevBg,
                    foregroundColor: sevFg,
                  ),
                  title: Text(
                    translateInconsistencyCategory(inc.category),
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  subtitle: Text(
                    '${inc.summary} (${pluralize(inc.totalCount, 'ocorrência', 'ocorrências')})',
                  ),
                  children: [
                    const Divider(height: 1),
                    Padding(
                      padding: const EdgeInsets.all(14),
                      child: Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          OutlinedButton.icon(
                            onPressed: () {
                              Clipboard.setData(
                                ClipboardData(
                                  text: buildInconsistencyExcerpt(
                                    widget.summary,
                                    inc,
                                  ),
                                ),
                              );
                            },
                            icon: const Icon(
                              Icons.copy_outlined,
                              size: 16,
                            ),
                            label: const Text('Copiar achado'),
                          ),
                          if (guide.targetTab != 0)
                            FilledButton.tonalIcon(
                              onPressed: () => widget.onJumpToTab(
                                guide.targetTab,
                                filesPreset: guide.targetFilesPreset,
                              ),
                              icon: const Icon(
                                Icons.open_in_new,
                                size: 16,
                              ),
                              label: Text(guide.drillDownLabel),
                            ),
                        ],
                      ),
                    ),
                    const Divider(height: 1),
                    for (var i = 0; i < inc.sampleEvidence.length; i++) ...[
                      if (i > 0) const Divider(height: 1),
                      _TechnicalEvidenceTile(
                        evidence: inc.sampleEvidence[i],
                        timezoneOffset: tz,
                      ),
                    ],
                  ],
                ),
              ),
            );
          },
        );
      },
    );
  }
}

class _TechnicalEvidenceTile extends StatelessWidget {
  final dynamic evidence;
  final String timezoneOffset;

  const _TechnicalEvidenceTile({
    required this.evidence,
    required this.timezoneOffset,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    if (evidence is Map<String, dynamic>) {
      if (evidence.containsKey('file_name')) {
        final created = evidence['created_utc']?.toString() ?? '';
        final modified = evidence['modified_utc']?.toString() ?? '';
        final delta = formatTimeInversionDelta(created, modified);
        final path =
            (evidence['logical_path'] ?? evidence['physical_path'] ?? '—')
                .toString();
        final tag = evidence['tag']?.toString() ?? '';
        return Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    evidence['file_name']?.toString() ?? '',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  if (delta.isNotEmpty)
                    SemanticBadge(
                      compact: true,
                      label: delta,
                      backgroundColor: fc.criticalContainer,
                      foregroundColor: fc.onCriticalContainer,
                    ),
                  if (tag.isNotEmpty)
                    Text(
                      tag,
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                    ),
                ],
              ),
              const SizedBox(height: 4),
              SelectableText(
                '$path\n'
                'Criação: ${formatLocalTimestamp(created, timezoneOffset, includeSeconds: true)} ($created)\n'
                'Modificação: ${formatLocalTimestamp(modified, timezoneOffset, includeSeconds: true)} ($modified)',
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: cs.onSurfaceVariant,
                      fontFeatures: kTabularFigures,
                    ),
              ),
            ],
          ),
        );
      }
      return ListTile(
        dense: true,
        title: Text(
          translateMetadataAlertCode(evidence['code']?.toString() ?? 'Alerta'),
          style: const TextStyle(fontWeight: FontWeight.w600),
        ),
        subtitle: SelectableText(
          evidence['detail']?.toString() ?? evidence.toString(),
        ),
      );
    }
    return ListTile(dense: true, title: Text(evidence.toString()));
  }
}

// =========================================================================
// Tab 2: Decoded Artifacts
// =========================================================================

class _DecodedArtifactsTab extends StatefulWidget {
  final CaseSummary summary;
  final CaseDbClient dbClient;

  const _DecodedArtifactsTab({
    super.key,
    required this.summary,
    required this.dbClient,
  });

  @override
  State<_DecodedArtifactsTab> createState() => _DecodedArtifactsTabState();
}

class _DecodedArtifactsTabState extends State<_DecodedArtifactsTab> {
  final _searchCtrl = TextEditingController();
  final _searchFocus = FocusNode();
  Timer? _debounce;
  String? _selectedModelType;
  String _activeSearch = '';
  PagedWindowCache<ArtifactRow>? _cache;

  int? _selectedArtifactId;
  ArtifactDetail? _selectedDetail;
  bool _loadingDetail = false;
  bool _showInspectorPane = true;
  bool _showCategoryPane = true;

  @override
  void initState() {
    super.initState();
    final models = widget.summary.modelCounts.keys.toList();
    if (models.isNotEmpty) _selectModel(models.first);
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _searchCtrl.dispose();
    _searchFocus.dispose();
    super.dispose();
  }

  void _selectModel(String modelType) {
    _selectedModelType = modelType;
    _selectedArtifactId = null;
    _selectedDetail = null;
    _rebuildCache();
  }

  void _onSearchChanged(String val) {
    setState(() {});
    _debounce?.cancel();
    _debounce = Timer(const Duration(milliseconds: 200), () {
      if (!mounted) return;
      final trimmed = val.trim();
      if (trimmed == _activeSearch) return;
      _activeSearch = trimmed;
      _selectedArtifactId = null;
      _selectedDetail = null;
      _rebuildCache();
    });
  }

  void _clearSearch() {
    _searchCtrl.clear();
    _debounce?.cancel();
    if (_activeSearch.isNotEmpty) {
      _activeSearch = '';
      _selectedArtifactId = null;
      _selectedDetail = null;
      _rebuildCache();
    } else {
      setState(() {});
    }
  }

  void _rebuildCache() {
    final mt = _selectedModelType;
    if (mt == null) return;
    _cache = PagedWindowCache<ArtifactRow>(
      pageSize: 200,
      maxPages: 3,
      fetcher: (limit, offset) => widget.dbClient.queryArtifacts(
        modelType: mt,
        searchQuery: _activeSearch,
        limit: limit,
        offset: offset,
      ),
    );
    _cache!.loadInitial(() {
      if (mounted) setState(() {});
    });
    setState(() {});
  }

  Future<void> _selectArtifact(
    ArtifactRow row, {
    required bool openInSheet,
  }) async {
    setState(() {
      _selectedArtifactId = row.id;
      _loadingDetail = true;
      if (!openInSheet) _showInspectorPane = true;
    });
    try {
      final detail = await widget.dbClient.getArtifactDetail(row.id);
      if (!mounted || _selectedArtifactId != row.id) return;
      setState(() {
        _selectedDetail = detail;
        _loadingDetail = false;
      });
      if (openInSheet && detail != null) {
        await showAdaptiveInspectorSheet(
          context: context,
          title: translateModelType(detail.row.modelType),
          child: _ArtifactDetailPane(
            detail: detail,
            timezoneOffset: widget.summary.meta.timezoneOffset,
          ),
        );
      }
    } catch (_) {
      if (!mounted) return;
      setState(() => _loadingDetail = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final counts = widget.summary.modelCounts;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final tz = widget.summary.meta.timezoneOffset;

    if (counts.isEmpty) {
      return const ForensicEmptyState(
        icon: Icons.forum_outlined,
        title: 'Nenhum artefato decodificado retido neste caso',
        description:
            'Nenhum artefato (mensagens, chamadas, notas, localizações) foi retido para o recorte analisado.',
      );
    }

    final categories = counts.entries.toList();

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.keyF, control: true): () =>
            _searchFocus.requestFocus(),
      },
      child: LayoutBuilder(
        builder: (context, constraints) {
          final useCategoryRail = constraints.maxWidth >= 980;
          final useSideInspector = constraints.maxWidth >= 760;

          final categoryChipStrip = Material(
            color: cs.surfaceContainerLow,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              child: Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final entry in categories)
                    ChoiceChip(
                      label: Text(
                        '${translateModelType(entry.key)} (${entry.value})',
                      ),
                      selected: entry.key == _selectedModelType,
                      onSelected: (_) => _selectModel(entry.key),
                    ),
                ],
              ),
            ),
          );

          final centerListPane = Column(
            children: [
              if (!useCategoryRail || !_showCategoryPane) ...[
                categoryChipStrip,
                const Divider(height: 1),
              ],
              Padding(
                padding: const EdgeInsets.all(10),
                child: Row(
                  children: [
                    if (useCategoryRail)
                      IconButton(
                        tooltip: _showCategoryPane
                            ? 'Ocultar categorias'
                            : 'Mostrar categorias',
                        visualDensity: VisualDensity.compact,
                        icon: Icon(
                          _showCategoryPane
                              ? Icons.view_list
                              : Icons.view_list_outlined,
                          size: 19,
                        ),
                        onPressed: () => setState(
                          () => _showCategoryPane = !_showCategoryPane,
                        ),
                      ),
                    Expanded(
                      child: TextField(
                        controller: _searchCtrl,
                        focusNode: _searchFocus,
                        onChanged: _onSearchChanged,
                        decoration: InputDecoration(
                          isDense: true,
                          prefixIcon: const Icon(Icons.search, size: 19),
                          hintText:
                              'Buscar em ${translateModelType(_selectedModelType ?? "")}...',
                          suffixIcon: _searchCtrl.text.isNotEmpty
                              ? IconButton(
                                  tooltip: 'Limpar busca',
                                  icon: const Icon(Icons.clear, size: 18),
                                  onPressed: _clearSearch,
                                )
                              : null,
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      pluralize(
                        _cache?.totalCount ?? 0,
                        'registro',
                        'registros',
                      ),
                      style: Theme.of(context).textTheme.labelMedium?.copyWith(
                            color: cs.onSurfaceVariant,
                            fontFeatures: kTabularFigures,
                          ),
                    ),
                    if (useSideInspector) ...[
                      const SizedBox(width: 4),
                      IconButton(
                        tooltip: _showInspectorPane
                            ? 'Ocultar inspetor'
                            : 'Mostrar inspetor',
                        visualDensity: VisualDensity.compact,
                        icon: Icon(
                          _showInspectorPane
                              ? Icons.view_sidebar
                              : Icons.view_sidebar_outlined,
                          size: 19,
                        ),
                        onPressed: () => setState(
                          () => _showInspectorPane = !_showInspectorPane,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              const Divider(height: 1),
              Expanded(
                child: _cache == null || !_cache!.initialized
                    ? ListView.separated(
                        itemCount: 8,
                        separatorBuilder: (_, _) => const Divider(height: 1),
                        itemBuilder: (_, _) => const SkeletonListTile(),
                      )
                    : _cache!.totalCount == 0
                        ? ForensicEmptyState(
                            icon: Icons.search_off_outlined,
                            title: 'Nenhum registro encontrado',
                            description: _activeSearch.isNotEmpty
                                ? 'Nenhum item corresponde à busca "$_activeSearch".'
                                : 'Esta categoria não possui registros retidos.',
                            actionLabel:
                                _activeSearch.isNotEmpty ? 'Limpar busca' : null,
                            onAction:
                                _activeSearch.isNotEmpty ? _clearSearch : null,
                          )
                        : ListView.separated(
                            itemCount: _cache!.totalCount,
                            separatorBuilder: (_, _) =>
                                const Divider(height: 1),
                            itemBuilder: (context, idx) {
                              final row = _cache!.getItem(idx, () {
                                if (mounted) setState(() {});
                              });
                              if (row == null) {
                                return const SkeletonListTile();
                              }
                              final isDeleted = row.deletedState.isNotEmpty &&
                                  row.deletedState.toLowerCase() != 'intact';
                              return ListTile(
                                dense: true,
                                selected: row.id == _selectedArtifactId,
                                title: Text(
                                  row.title.isNotEmpty
                                      ? row.title
                                      : '(${translateModelType(row.modelType)})',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                                subtitle: Text(
                                  '${row.subtitle.isNotEmpty ? "${row.subtitle} · " : ""}'
                                  '${row.source.isNotEmpty ? "${row.source} · " : ""}'
                                  '${row.timestampUtc.isNotEmpty ? formatLocalTimestamp(row.timestampUtc, tz, includeSeconds: true) : "Sem data"}',
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                ),
                                trailing: isDeleted
                                    ? SemanticBadge(
                                        compact: true,
                                        label: row.deletedState,
                                        backgroundColor: fc.highContainer,
                                        foregroundColor: fc.onHighContainer,
                                      )
                                    : (!useSideInspector
                                        ? Icon(
                                            Icons.chevron_right,
                                            size: 18,
                                            color: cs.onSurfaceVariant,
                                          )
                                        : null),
                                onTap: () => _selectArtifact(
                                  row,
                                  openInSheet: !useSideInspector,
                                ),
                              );
                            },
                          ),
              ),
            ],
          );

          final inspectorPane = Material(
            color: cs.surfaceContainerLowest,
            child: _loadingDetail
                ? const Center(child: CircularProgressIndicator())
                : _selectedDetail == null
                    ? const ForensicEmptyState(
                        icon: Icons.touch_app_outlined,
                        title: 'Selecione um registro',
                        description:
                            'Selecione um item da lista para inspecionar os dados estruturados e o JSON bruto.',
                      )
                    : _ArtifactDetailPane(
                        detail: _selectedDetail!,
                        timezoneOffset: tz,
                      ),
          );

          final listAndInspector = useSideInspector
              ? AdaptiveResizableSplitPane(
                  primaryPane: centerListPane,
                  secondaryPane: inspectorPane,
                  initialSecondaryWidth:
                      constraints.maxWidth >= 1240 ? 400 : 340,
                  minSecondaryWidth: 290,
                  maxSecondaryWidth: 540,
                  minPrimaryWidth: 300,
                  secondaryVisible: _showInspectorPane,
                )
              : centerListPane;

          if (!useCategoryRail || !_showCategoryPane) {
            return listAndInspector;
          }

          return Row(
            children: [
              SizedBox(
                width: 224,
                child: Material(
                  color: cs.surfaceContainerLowest,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      PaneHeaderBar(
                        title: 'Categorias (${categories.length})',
                      ),
                      Expanded(
                        child: ListView.builder(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 6,
                            vertical: 6,
                          ),
                          itemCount: categories.length,
                          itemBuilder: (context, idx) {
                            final entry = categories[idx];
                            final label = translateModelType(entry.key);
                            final showRaw = label != entry.key;
                            return Padding(
                              padding: const EdgeInsets.only(bottom: 2),
                              child: ListTile(
                                dense: true,
                                selected: entry.key == _selectedModelType,
                                title: Text(
                                  label,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w500,
                                  ),
                                ),
                                subtitle: showRaw
                                    ? Text(
                                        entry.key,
                                        style: Theme.of(context)
                                            .textTheme
                                            .labelSmall
                                            ?.copyWith(
                                              color: cs.onSurfaceVariant,
                                            ),
                                      )
                                    : null,
                                trailing: Text(
                                  '${entry.value}',
                                  style: Theme.of(context)
                                      .textTheme
                                      .labelMedium
                                      ?.copyWith(
                                        color: cs.onSurfaceVariant,
                                        fontFeatures: kTabularFigures,
                                      ),
                                ),
                                onTap: () => _selectModel(entry.key),
                              ),
                            );
                          },
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const VerticalDivider(width: 1),
              Expanded(child: listAndInspector),
            ],
          );
        },
      ),
    );
  }
}

class _ArtifactDetailPane extends StatefulWidget {
  final ArtifactDetail detail;
  final String timezoneOffset;

  const _ArtifactDetailPane({
    required this.detail,
    required this.timezoneOffset,
  });

  @override
  State<_ArtifactDetailPane> createState() => _ArtifactDetailPaneState();
}

class _ArtifactDetailPaneState extends State<_ArtifactDetailPane> {
  bool _jsonExpanded = true;

  @override
  Widget build(BuildContext context) {
    final detail = widget.detail;
    final p = detail.payload;
    final cs = Theme.of(context).colorScheme;
    final prettyJson =
        const JsonEncoder.withIndent('  ').convert(detail.payload);

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      translateModelType(detail.row.modelType),
                      style: Theme.of(context).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                    ),
                    Text(
                      'Tipo XML: ${detail.row.modelType}',
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                    ),
                  ],
                ),
              ),
              CopyIconButton(
                textToCopy: prettyJson,
                tooltip: 'Copiar dados brutos (JSON)',
                snackbarMessage: 'JSON copiado.',
                iconSize: 18,
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            'ID XML: ${detail.xmlId.isEmpty ? "—" : detail.xmlId} · Extração: ${detail.extractionId}',
            style: Theme.of(context).textTheme.bodySmall,
          ),
          if (detail.row.timestampUtc.isNotEmpty) ...[
            const SizedBox(height: 3),
            Text(
              'Data local: ${formatLocalTimestamp(detail.row.timestampUtc, widget.timezoneOffset, includeSeconds: true)}',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w500,
                    fontFeatures: kTabularFigures,
                  ),
            ),
            Text(
              'UTC original: ${detail.row.timestampUtc}',
              style: Theme.of(context).textTheme.labelSmall?.copyWith(
                    color: cs.onSurfaceVariant,
                    fontFeatures: kTabularFigures,
                  ),
            ),
          ],
          const Divider(height: 22),
          if (detail.row.modelType == 'Chat' && p['messages'] is List) ...[
            Text(
              'Mensagens (${(p['messages'] as List).length})',
              style: Theme.of(context).textTheme.titleSmall,
            ),
            const SizedBox(height: 8),
            for (final msg in (p['messages'] as List).take(50))
              if (msg is Map)
                Card(
                  margin: const EdgeInsets.only(bottom: 8),
                  child: ListTile(
                    dense: true,
                    title: Text(
                      '${_partyLabel(msg['from'])} · ${msg['timestamp'] ?? ''}',
                    ),
                    subtitle: SelectableText(msg['body']?.toString() ?? ''),
                  ),
                ),
            const Divider(height: 22),
          ],
          if (detail.row.modelType == 'Password') ...[
            _InspectorField(
              label: 'Senha decodificada',
              value: p['decode_ok'] == true
                  ? (p['decoded_password']?.toString() ?? '')
                  : '(Não decodificável como UTF-8)',
              monospace: true,
              copyValue: p['decode_ok'] == true
                  ? p['decoded_password']?.toString()
                  : null,
            ),
            const SizedBox(height: 10),
            _InspectorField(
              label: 'Base64 original',
              value: p['raw_base64']?.toString() ?? '',
              monospace: true,
              copyValue: p['raw_base64']?.toString(),
            ),
            const Divider(height: 22),
          ],
          if (detail.row.modelType == 'Location' && p['position'] is Map) ...[
            _InspectorField(
              label: 'Coordenadas',
              value:
                  'Lat: ${(p['position'] as Map)['latitude']}, Lon: ${(p['position'] as Map)['longitude']}',
              copyValue:
                  '${(p['position'] as Map)['latitude']}, ${(p['position'] as Map)['longitude']}',
            ),
            if (p['address'] is Map) ...[
              const SizedBox(height: 10),
              _InspectorField(
                label: 'Endereço',
                value: (p['address'] as Map)['street1']?.toString() ?? '',
              ),
            ],
            const Divider(height: 22),
          ],
          if (detail.row.modelType == 'Call' && p['parties'] is List) ...[
            _InspectorField(
              label: 'Duração / Participantes',
              value:
                  '${p['duration'] ?? "—"} · ${p['parties_summary'] ?? "—"}',
            ),
            const Divider(height: 22),
          ],
          InkWell(
            onTap: () => setState(() => _jsonExpanded = !_jsonExpanded),
            borderRadius: BorderRadius.circular(8),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      'Dados brutos (JSON)',
                      style: Theme.of(context).textTheme.titleSmall?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                    ),
                  ),
                  Icon(
                    _jsonExpanded ? Icons.expand_less : Icons.expand_more,
                    size: 18,
                    color: cs.onSurfaceVariant,
                  ),
                ],
              ),
            ),
          ),
          AnimatedCrossFade(
            duration: AdaptiveMetrics.motion(context, 160),
            crossFadeState: _jsonExpanded
                ? CrossFadeState.showFirst
                : CrossFadeState.showSecond,
            firstChild: Container(
              width: double.infinity,
              margin: const EdgeInsets.only(top: 6),
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: cs.surfaceContainerLow,
                borderRadius: BorderRadius.circular(8),
              ),
              child: SelectableText(
                prettyJson,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontFamily: 'Consolas',
                      fontSize: 11.5,
                    ),
              ),
            ),
            secondChild: const SizedBox.shrink(),
          ),
        ],
      ),
    );
  }

  String _partyLabel(dynamic party) {
    if (party is Map) {
      return (party['name'] ?? party['identifier'] ?? 'Desconhecido')
          .toString();
    }
    return party?.toString() ?? 'Desconhecido';
  }
}

// =========================================================================
// Tab 3: Files
// =========================================================================

class _FilesTab extends StatefulWidget {
  final CaseSummary summary;
  final CaseDbClient dbClient;
  final FilesFilterPreset filterPreset;
  final int filterPresetRevision;

  const _FilesTab({
    super.key,
    required this.summary,
    required this.dbClient,
    required this.filterPreset,
    required this.filterPresetRevision,
  });

  @override
  State<_FilesTab> createState() => _FilesTabState();
}

class _FilesTabState extends State<_FilesTab> {
  final _searchCtrl = TextEditingController();
  final _searchFocus = FocusNode();
  Timer? _debounce;

  String? _selectedTag;
  bool _onlyManipulated = false;
  bool _onlyAfterCutoff = true;
  String _search = '';
  FileRow? _selectedFile;
  bool _showInspectorPane = true;
  bool _tagsExpanded = false;

  late PagedWindowCache<FileRow> _cache;

  @override
  void initState() {
    super.initState();
    _applyPreset(widget.filterPreset, rebuild: false);
    _rebuildCache();
  }

  @override
  void didUpdateWidget(covariant _FilesTab oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.filterPresetRevision != oldWidget.filterPresetRevision ||
        widget.filterPreset != oldWidget.filterPreset) {
      _applyPreset(widget.filterPreset, rebuild: true);
    }
  }

  void _applyPreset(FilesFilterPreset preset, {required bool rebuild}) {
    _selectedTag = null;
    _selectedFile = null;
    switch (preset) {
      case FilesFilterPreset.manipulatedOnly:
        _onlyManipulated = true;
        _onlyAfterCutoff = false;
      case FilesFilterPreset.allAfterCutoff:
        _onlyManipulated = false;
        _onlyAfterCutoff = true;
      case FilesFilterPreset.all:
        _onlyManipulated = false;
        _onlyAfterCutoff = false;
    }
    if (rebuild) _rebuildCache();
  }

  void _resetFilters() {
    _searchCtrl.clear();
    _search = '';
    _selectedTag = null;
    _onlyManipulated = false;
    _onlyAfterCutoff = true;
    _selectedFile = null;
    _rebuildCache();
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _searchCtrl.dispose();
    _searchFocus.dispose();
    super.dispose();
  }

  void _rebuildCache() {
    _cache = PagedWindowCache<FileRow>(
      pageSize: 200,
      maxPages: 3,
      fetcher: (limit, offset) => widget.dbClient.queryFiles(
        tag: _selectedTag,
        onlyManipulated: _onlyManipulated,
        onlyAfterCutoff: _onlyAfterCutoff,
        search: _search,
        limit: limit,
        offset: offset,
      ),
    );
    _cache.loadInitial(() {
      if (mounted) setState(() {});
    });
    setState(() {});
  }

  void _onSelectFile(FileRow file, {required bool openInSheet}) {
    setState(() {
      _selectedFile = file;
      if (!openInSheet) _showInspectorPane = true;
    });
    if (openInSheet) {
      showAdaptiveInspectorSheet(
        context: context,
        title: file.fileName.isNotEmpty ? file.fileName : 'Detalhes do arquivo',
        child: _FileInspectorPane(
          file: file,
          timezoneOffset: widget.summary.meta.timezoneOffset,
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final allTags = widget.summary.fileTagCounts.entries.take(25).toList();
    final visibleTags = _tagsExpanded ? allTags : allTags.take(5).toList();
    final extraTagCount = allTags.length - visibleTags.length;

    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final tz = widget.summary.meta.timezoneOffset;
    final hasActiveCustomFilter =
        _search.isNotEmpty || _selectedTag != null || _onlyManipulated;

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.keyF, control: true): () =>
            _searchFocus.requestFocus(),
      },
      child: LayoutBuilder(
        builder: (context, constraints) {
          final useSideInspector = constraints.maxWidth >= 780;

          final listPane = Column(
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: TextField(
                            controller: _searchCtrl,
                            focusNode: _searchFocus,
                            onChanged: (val) {
                              setState(() {});
                              _debounce?.cancel();
                              _debounce =
                                  Timer(const Duration(milliseconds: 200), () {
                                if (!mounted) return;
                                _search = val.trim();
                                _rebuildCache();
                              });
                            },
                            decoration: InputDecoration(
                              isDense: true,
                              prefixIcon: const Icon(Icons.search, size: 19),
                              hintText:
                                  'Filtrar por nome ou caminho do arquivo...',
                              suffixIcon: _searchCtrl.text.isNotEmpty
                                  ? IconButton(
                                      tooltip: 'Limpar filtro',
                                      icon: const Icon(Icons.clear, size: 18),
                                      onPressed: () {
                                        _searchCtrl.clear();
                                        _search = '';
                                        _rebuildCache();
                                      },
                                    )
                                  : null,
                            ),
                          ),
                        ),
                        const SizedBox(width: 10),
                        Text(
                          pluralize(_cache.totalCount, 'arquivo', 'arquivos'),
                          style:
                              Theme.of(context).textTheme.labelMedium?.copyWith(
                                    color: cs.onSurfaceVariant,
                                    fontFeatures: kTabularFigures,
                                  ),
                        ),
                        if (useSideInspector) ...[
                          const SizedBox(width: 4),
                          IconButton(
                            tooltip: _showInspectorPane
                                ? 'Ocultar inspetor'
                                : 'Mostrar inspetor',
                            visualDensity: VisualDensity.compact,
                            icon: Icon(
                              _showInspectorPane
                                  ? Icons.view_sidebar
                                  : Icons.view_sidebar_outlined,
                              size: 19,
                            ),
                            onPressed: () => setState(
                              () => _showInspectorPane = !_showInspectorPane,
                            ),
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 8),
                    AnimatedSize(
                      duration: AdaptiveMetrics.motion(context, 160),
                      alignment: Alignment.topLeft,
                      child: Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          FilterChip(
                            label: Text(
                              'Pós-apreensão (${widget.summary.filesAfterCutoffCount})',
                            ),
                            selected: _onlyAfterCutoff &&
                                !_onlyManipulated &&
                                _selectedTag == null,
                            onSelected: (_) {
                              _onlyAfterCutoff = true;
                              _onlyManipulated = false;
                              _selectedTag = null;
                              _selectedFile = null;
                              _rebuildCache();
                            },
                          ),
                          FilterChip(
                            label: Text(
                              'Inversão temporal M < C (${widget.summary.manipulatedFilesCount})',
                            ),
                            selected: _onlyManipulated,
                            onSelected: (_) {
                              _onlyManipulated = true;
                              _onlyAfterCutoff = false;
                              _selectedTag = null;
                              _selectedFile = null;
                              _rebuildCache();
                            },
                          ),
                          for (final t in visibleTags)
                            FilterChip(
                              label: Text('${t.key} (${t.value})'),
                              selected:
                                  _selectedTag == t.key && !_onlyManipulated,
                              onSelected: (_) {
                                _selectedTag = t.key;
                                _onlyManipulated = false;
                                _onlyAfterCutoff = true;
                                _selectedFile = null;
                                _rebuildCache();
                              },
                            ),
                          if (allTags.length > 5)
                            ActionChip(
                              avatar: Icon(
                                _tagsExpanded
                                    ? Icons.expand_less
                                    : Icons.expand_more,
                                size: 16,
                              ),
                              label: Text(
                                _tagsExpanded
                                    ? 'Menos tags'
                                    : '+$extraTagCount tags',
                              ),
                              onPressed: () => setState(
                                () => _tagsExpanded = !_tagsExpanded,
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              const Divider(height: 1),
              Expanded(
                child: !_cache.initialized
                    ? ListView.separated(
                        itemCount: 8,
                        separatorBuilder: (_, _) => const Divider(height: 1),
                        itemBuilder: (_, _) => const SkeletonListTile(),
                      )
                    : _cache.totalCount == 0
                        ? ForensicEmptyState(
                            icon: Icons.filter_list_off,
                            title: 'Nenhum arquivo encontrado',
                            description: hasActiveCustomFilter
                                ? 'Nenhum arquivo corresponde aos filtros atuais.'
                                : 'Nenhum arquivo retido neste caso.',
                            actionLabel: hasActiveCustomFilter
                                ? 'Limpar filtros'
                                : null,
                            onAction: hasActiveCustomFilter
                                ? _resetFilters
                                : null,
                          )
                        : ListView.separated(
                            itemCount: _cache.totalCount,
                            separatorBuilder: (_, _) =>
                                const Divider(height: 1),
                            itemBuilder: (context, idx) {
                              final f = _cache.getItem(idx, () {
                                if (mounted) setState(() {});
                              });
                              if (f == null) {
                                return const SkeletonListTile();
                              }
                              final isSelected = _selectedFile?.id == f.id;
                              return ListTile(
                                dense: true,
                                selected: isSelected,
                                tileColor:
                                    f.isTimestampManipulated && !isSelected
                                        ? fc.criticalContainer
                                            .withValues(alpha: 0.4)
                                        : null,
                                title: Row(
                                  children: [
                                    Expanded(
                                      child: Text(
                                        f.fileName.isNotEmpty
                                            ? f.fileName
                                            : f.logicalPath,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontWeight: FontWeight.w500,
                                        ),
                                      ),
                                    ),
                                    if (f.isTimestampManipulated) ...[
                                      const SizedBox(width: 6),
                                      SemanticBadge(
                                        compact: true,
                                        label: 'M < C',
                                        backgroundColor: fc.critical,
                                        foregroundColor: Colors.white,
                                      ),
                                    ],
                                  ],
                                ),
                                subtitle: Text(
                                  '${f.logicalPath.isNotEmpty ? f.logicalPath : f.physicalPath}\n'
                                  'Criação: ${formatLocalTimestamp(f.createdUtc, tz, includeSeconds: true)} · '
                                  'Modificação: ${formatLocalTimestamp(f.modifiedUtc, tz, includeSeconds: true)}',
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                ),
                                trailing: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Text(
                                      formatFileSize(f.sizeBytes),
                                      style: Theme.of(context)
                                          .textTheme
                                          .labelSmall
                                          ?.copyWith(
                                            fontFeatures: kTabularFigures,
                                          ),
                                    ),
                                    if (!useSideInspector) ...[
                                      const SizedBox(width: 4),
                                      Icon(
                                        Icons.chevron_right,
                                        size: 18,
                                        color: cs.onSurfaceVariant,
                                      ),
                                    ],
                                  ],
                                ),
                                onTap: () => _onSelectFile(
                                  f,
                                  openInSheet: !useSideInspector,
                                ),
                              );
                            },
                          ),
              ),
            ],
          );

          if (!useSideInspector) return listPane;

          final inspectorPane = Material(
            color: cs.surfaceContainerLowest,
            child: _selectedFile == null
                ? const ForensicEmptyState(
                    icon: Icons.manage_search_outlined,
                    title: 'Inspetor de arquivo',
                    description:
                        'Selecione um arquivo para ver caminhos completos, hash MD5 e comparação temporal.',
                  )
                : _FileInspectorPane(
                    file: _selectedFile!,
                    timezoneOffset: tz,
                  ),
          );

          return AdaptiveResizableSplitPane(
            primaryPane: listPane,
            secondaryPane: inspectorPane,
            initialSecondaryWidth: constraints.maxWidth >= 1200 ? 400 : 350,
            minSecondaryWidth: 290,
            maxSecondaryWidth: 540,
            minPrimaryWidth: 340,
            secondaryVisible: _showInspectorPane,
          );
        },
      ),
    );
  }
}

class _FileInspectorPane extends StatelessWidget {
  final FileRow file;
  final String timezoneOffset;

  const _FileInspectorPane({
    required this.file,
    required this.timezoneOffset,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final delta = formatTimeInversionDelta(file.createdUtc, file.modifiedUtc);

    final metaSummary = [
      if (file.tag.isNotEmpty) file.tag,
      formatFileSize(file.sizeBytes),
    ].join(' · ');

    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            file.fileName.isNotEmpty ? file.fileName : '(Sem nome)',
            style: Theme.of(context).textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                metaSummary,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: cs.onSurfaceVariant,
                      fontFeatures: kTabularFigures,
                    ),
              ),
              if (file.isAfterCutoff)
                SemanticBadge(
                  compact: true,
                  label: 'Pós-apreensão',
                  backgroundColor: fc.highContainer,
                  foregroundColor: fc.onHighContainer,
                ),
            ],
          ),
          if (file.isTimestampManipulated) ...[
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: fc.criticalContainer,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Inversão temporal (Modificação < Criação)',
                    style: Theme.of(context).textTheme.labelMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                          color: fc.onCriticalContainer,
                        ),
                  ),
                  if (delta.isNotEmpty) ...[
                    const SizedBox(height: 3),
                    Text(
                      '$delta (ModifyTime < CreationTime)',
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: fc.onCriticalContainer,
                          ),
                    ),
                  ],
                ],
              ),
            ),
          ],
          if (file.importantDbDesc.isNotEmpty) ...[
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: fc.mediumContainer,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                'Banco crítico do aparelho: ${file.importantDbDesc}',
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontWeight: FontWeight.w500,
                      color: fc.onMediumContainer,
                    ),
              ),
            ),
          ],
          const Divider(height: 22),
          _InspectorField(
            label: 'Criação (Local)',
            value: formatLocalTimestamp(
              file.createdUtc,
              timezoneOffset,
              includeSeconds: true,
            ),
            subvalue:
                file.createdUtc.isNotEmpty ? 'UTC: ${file.createdUtc}' : null,
          ),
          const SizedBox(height: 10),
          _InspectorField(
            label: 'Modificação (Local)',
            value: formatLocalTimestamp(
              file.modifiedUtc,
              timezoneOffset,
              includeSeconds: true,
            ),
            subvalue:
                file.modifiedUtc.isNotEmpty ? 'UTC: ${file.modifiedUtc}' : null,
          ),
          const Divider(height: 22),
          _InspectorField(
            label: 'Caminho lógico',
            value: file.logicalPath,
            monospace: true,
            copyValue: file.logicalPath.isEmpty ? null : file.logicalPath,
          ),
          const SizedBox(height: 10),
          _InspectorField(
            label: 'Caminho físico',
            value: file.physicalPath,
            monospace: true,
            copyValue: file.physicalPath.isEmpty ? null : file.physicalPath,
          ),
          const SizedBox(height: 10),
          _InspectorField(
            label: 'Hash MD5',
            value: file.md5,
            monospace: true,
            copyValue: file.md5.isEmpty ? null : file.md5,
          ),
          const SizedBox(height: 12),
          Text(
            'Sistema de arquivos: ${file.fs.isEmpty ? "—" : file.fs} · FSID: ${file.fsid.isEmpty ? "—" : file.fsid} · Extração: ${file.extractionId}',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  color: cs.onSurfaceVariant,
                ),
          ),
        ],
      ),
    );
  }
}

class _InspectorField extends StatelessWidget {
  final String label;
  final String value;
  final String? subvalue;
  final bool monospace;
  final String? copyValue;

  const _InspectorField({
    required this.label,
    required this.value,
    this.subvalue,
    this.monospace = false,
    this.copyValue,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Row(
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
                value.trim().isEmpty ? '—' : value.trim(),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontFamily: monospace ? 'Consolas' : null,
                      fontWeight: FontWeight.w500,
                      fontFeatures: kTabularFigures,
                    ),
              ),
              if (subvalue != null) ...[
                const SizedBox(height: 2),
                SelectableText(
                  subvalue!,
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: cs.onSurfaceVariant,
                        fontFeatures: kTabularFigures,
                      ),
                ),
              ],
            ],
          ),
        ),
        if (copyValue != null && copyValue!.isNotEmpty)
          CopyIconButton(
            textToCopy: copyValue!,
            tooltip: 'Copiar $label',
            snackbarMessage: '$label copiado.',
            iconSize: 15,
          ),
      ],
    );
  }
}

// =========================================================================
// Tab 4: Critical Device Databases
// =========================================================================

class _ImportantDatabasesTab extends StatefulWidget {
  final CaseSummary summary;
  final CaseDbClient dbClient;

  const _ImportantDatabasesTab({
    super.key,
    required this.summary,
    required this.dbClient,
  });

  @override
  State<_ImportantDatabasesTab> createState() => _ImportantDatabasesTabState();
}

class _ImportantDatabasesTabState extends State<_ImportantDatabasesTab> {
  late final PagedWindowCache<FileRow> _cache;
  FileRow? _selectedDb;

  @override
  void initState() {
    super.initState();
    _cache = PagedWindowCache<FileRow>(
      pageSize: 200,
      maxPages: 3,
      fetcher: (limit, offset) =>
          widget.dbClient.queryImportantDatabases(limit: limit, offset: offset),
    );
    _cache.loadInitial(() {
      if (mounted) setState(() {});
    });
  }

  void _onSelectDb(FileRow dbFile, {required bool openInSheet}) {
    setState(() => _selectedDb = dbFile);
    if (openInSheet) {
      showAdaptiveInspectorSheet(
        context: context,
        title: dbFile.fileName,
        child: _FileInspectorPane(
          file: dbFile,
          timezoneOffset: widget.summary.meta.timezoneOffset,
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final tz = widget.summary.meta.timezoneOffset;
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);

    if (!_cache.initialized) {
      return ListView.separated(
        itemCount: 6,
        separatorBuilder: (_, _) => const Divider(height: 1),
        itemBuilder: (_, _) => const SkeletonListTile(),
      );
    }
    if (_cache.totalCount == 0) {
      return ForensicEmptyState(
        icon: Icons.storage_outlined,
        iconColor: fc.ok,
        title: 'Nenhum banco crítico do aparelho alterado',
        description:
            'Nenhum dos 30 bancos monitorados (WhatsApp, SMS, chamadas, sistema) foi modificado após a data da apreensão.',
      );
    }

    return LayoutBuilder(
      builder: (context, constraints) {
        final useSideInspector = constraints.maxWidth >= 780;

        final listPane = ListView.separated(
          itemCount: _cache.totalCount,
          separatorBuilder: (_, _) => const Divider(height: 1),
          itemBuilder: (context, idx) {
            final dbFile = _cache.getItem(idx, () {
              if (mounted) setState(() {});
            });
            if (dbFile == null) {
              return const SkeletonListTile();
            }
            return ListTile(
              selected: _selectedDb?.id == dbFile.id,
              leading: Icon(
                Icons.storage_outlined,
                color: fc.medium,
              ),
              title: Text(
                '${dbFile.fileName} — ${dbFile.importantDbDesc}',
                style: const TextStyle(fontWeight: FontWeight.w500),
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
              subtitle: Text(
                '${dbFile.logicalPath.isNotEmpty ? dbFile.logicalPath : dbFile.physicalPath}\n'
                'Modificação: ${formatLocalTimestamp(dbFile.modifiedUtc, tz, includeSeconds: true)}',
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
              ),
              trailing: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    formatFileSize(dbFile.sizeBytes),
                    style: Theme.of(context).textTheme.labelSmall?.copyWith(
                          fontFeatures: kTabularFigures,
                        ),
                  ),
                  if (!useSideInspector) ...[
                    const SizedBox(width: 4),
                    Icon(
                      Icons.chevron_right,
                      size: 18,
                      color: cs.onSurfaceVariant,
                    ),
                  ],
                ],
              ),
              onTap: () => _onSelectDb(
                dbFile,
                openInSheet: !useSideInspector,
              ),
            );
          },
        );

        if (!useSideInspector) return listPane;

        final inspectorPane = Material(
          color: cs.surfaceContainerLowest,
          child: _selectedDb == null
              ? const ForensicEmptyState(
                  icon: Icons.storage_outlined,
                  title: 'Inspetor de banco do aparelho',
                  description:
                      'Selecione um banco crítico para auditar caminhos, MD5 e datas locais e UTC.',
                )
              : _FileInspectorPane(
                  file: _selectedDb!,
                  timezoneOffset: tz,
                ),
        );

        return AdaptiveResizableSplitPane(
          primaryPane: listPane,
          secondaryPane: inspectorPane,
          initialSecondaryWidth: 380,
          minSecondaryWidth: 290,
          maxSecondaryWidth: 520,
          minPrimaryWidth: 340,
        );
      },
    );
  }
}

// =========================================================================
// Tab 5: Forensic Images & Metadata
// =========================================================================

class _ImagesAndMetaTab extends StatefulWidget {
  final CaseSummary summary;
  final CaseDbClient dbClient;

  const _ImagesAndMetaTab({
    super.key,
    required this.summary,
    required this.dbClient,
  });

  @override
  State<_ImagesAndMetaTab> createState() => _ImagesAndMetaTabState();
}

class _ImagesAndMetaTabState extends State<_ImagesAndMetaTab> {
  final _filterCtrl = TextEditingController();
  List<ImageRow> _images = const [];
  bool _loading = true;
  String _metaFilter = '';

  @override
  void initState() {
    super.initState();
    _loadImages();
  }

  @override
  void dispose() {
    _filterCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadImages() async {
    try {
      final list = await widget.dbClient.queryImages();
      if (!mounted) return;
      setState(() {
        _images = list;
        _loading = false;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final filter = _metaFilter.toLowerCase();
    final metaEntries = widget.summary.meta.raw.entries.where((e) {
      if (filter.isEmpty) return true;
      return e.key.toLowerCase().contains(filter) ||
          e.value.toLowerCase().contains(filter);
    }).toList()
      ..sort((a, b) => a.key.compareTo(b.key));

    return LayoutBuilder(
      builder: (context, constraints) {
        final useDesktopSplit = constraints.maxWidth >= 960;

        final imagesCard = Card(
          clipBehavior: Clip.antiAlias,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              PaneHeaderBar(
                icon: Icons.disc_full_outlined,
                title: 'Imagens forenses (${_images.length})',
              ),
              if (_loading)
                const SkeletonListTile()
              else if (_images.isEmpty)
                const Padding(
                  padding: EdgeInsets.all(16),
                  child: Text('Nenhuma imagem forense registrada.'),
                )
              else
                Column(
                  children: [
                    for (var i = 0; i < _images.length; i++) ...[
                      if (i > 0) const Divider(height: 1),
                      Padding(
                        padding: const EdgeInsets.all(14),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 8,
                              runSpacing: 4,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                Text(
                                  _images[i].imageKey.isEmpty
                                      ? 'Imagem #${i + 1}'
                                      : _images[i].imageKey,
                                  style: const TextStyle(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                Text(
                                  [
                                    _images[i].sizeBytes != null
                                        ? formatFileSize(_images[i].sizeBytes!)
                                        : _images[i].sizeRaw,
                                    if (_images[i].imageType.isNotEmpty)
                                      _images[i].imageType,
                                  ].join(' · '),
                                  style: Theme.of(context)
                                      .textTheme
                                      .labelSmall
                                      ?.copyWith(
                                        color: cs.onSurfaceVariant,
                                        fontFeatures: kTabularFigures,
                                      ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 6),
                            _InspectorField(
                              label: 'Caminho',
                              value: _images[i].path,
                              monospace: true,
                              copyValue: _images[i].path,
                            ),
                            if (_images[i].sha256.isNotEmpty) ...[
                              const SizedBox(height: 6),
                              _InspectorField(
                                label: 'SHA-256',
                                value: _images[i].sha256,
                                monospace: true,
                                copyValue: _images[i].sha256,
                              ),
                            ],
                          ],
                        ),
                      ),
                    ],
                  ],
                ),
            ],
          ),
        );

        final metadataSection = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _filterCtrl,
              onChanged: (v) => setState(() => _metaFilter = v.trim()),
              decoration: InputDecoration(
                isDense: true,
                prefixIcon: const Icon(Icons.search, size: 19),
                hintText: 'Filtrar metadados do caso e extrações...',
                suffixIcon: _metaFilter.isNotEmpty
                    ? IconButton(
                        tooltip: 'Limpar filtro',
                        icon: const Icon(Icons.clear, size: 18),
                        onPressed: () {
                          _filterCtrl.clear();
                          setState(() => _metaFilter = '');
                        },
                      )
                    : null,
              ),
            ),
            const SizedBox(height: 12),
            Card(
              clipBehavior: Clip.antiAlias,
              child: ExpansionTile(
                initiallyExpanded: true,
                leading: Icon(Icons.info_outline,
                    size: 20, color: cs.onSurfaceVariant),
                title: Text(
                  'Metadados do caso (${metaEntries.length})',
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.w600),
                ),
                childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
                children: [
                  const Divider(height: 1),
                  const SizedBox(height: 12),
                  if (metaEntries.isEmpty)
                    Text(
                      'Nenhum metadado corresponde a "$_metaFilter".',
                      style: Theme.of(context)
                          .textTheme
                          .bodySmall
                          ?.copyWith(color: cs.onSurfaceVariant),
                    )
                  else
                    _MetadataKeyValueGrid(
                      entries: [
                        for (final e in metaEntries) (e.key, e.value),
                      ],
                    ),
                ],
              ),
            ),
            for (final ext in widget.summary.extractions) ...[
              const SizedBox(height: 10),
              _ExtractionMetadataCard(ext: ext, filter: filter),
            ],
          ],
        );

        if (useDesktopSplit) {
          final leftPane = SingleChildScrollView(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                imagesCard,
                if (widget.summary.extractions.isNotEmpty) ...[
                  const SizedBox(height: 14),
                  Card(
                    clipBehavior: Clip.antiAlias,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        PaneHeaderBar(
                          icon: Icons.smartphone_outlined,
                          title:
                              'Extrações registradas (${widget.summary.extractions.length})',
                        ),
                        for (var i = 0;
                            i < widget.summary.extractions.length;
                            i++) ...[
                          if (i > 0) const Divider(height: 1),
                          ListTile(
                            dense: true,
                            title: Text(
                              widget.summary.extractions[i].name.isNotEmpty
                                  ? widget.summary.extractions[i].name
                                  : 'Extração #${widget.summary.extractions[i].id}',
                              style:
                                  const TextStyle(fontWeight: FontWeight.w500),
                            ),
                            subtitle: Text(
                              '${widget.summary.extractions[i].translatedType} · '
                              '${widget.summary.extractions[i].fullName.isNotEmpty ? widget.summary.extractions[i].fullName : widget.summary.extractions[i].deviceName}',
                            ),
                            trailing: widget
                                    .summary.extractions[i].integrity.isNotEmpty
                                ? Text(
                                    widget.summary.extractions[i].integrity,
                                    style: Theme.of(context)
                                        .textTheme
                                        .labelMedium
                                        ?.copyWith(
                                          color: cs.onSurfaceVariant,
                                        ),
                                  )
                                : null,
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          );

          final rightPane = SingleChildScrollView(
            padding: const EdgeInsets.all(18),
            child: metadataSection,
          );

          return AdaptiveResizableSplitPane(
            secondaryOnLeft: true,
            secondaryPane: leftPane,
            primaryPane: rightPane,
            initialSecondaryWidth:
                constraints.maxWidth >= 1260 ? 440 : 380,
            minSecondaryWidth: 320,
            maxSecondaryWidth: 580,
            minPrimaryWidth: 420,
          );
        }

        final layout = AdaptiveMetrics.fromWidth(
          constraints.maxWidth,
          height: constraints.maxHeight,
        );
        return SingleChildScrollView(
          padding: EdgeInsets.symmetric(
            horizontal: layout.pagePadding,
            vertical: 14,
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              imagesCard,
              const SizedBox(height: 14),
              metadataSection,
            ],
          ),
        );
      },
    );
  }
}

class _ExtractionMetadataCard extends StatelessWidget {
  final ExtractionInfo ext;
  final String filter;

  const _ExtractionMetadataCard({
    required this.ext,
    required this.filter,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final filtered = ext.metadata.entries
        .where(
          (e) =>
              filter.isEmpty ||
              e.key.toLowerCase().contains(filter) ||
              e.value.toString().toLowerCase().contains(filter),
        )
        .map((e) => (e.key, e.value.toString()))
        .toList();

    return Card(
      clipBehavior: Clip.antiAlias,
      child: ExpansionTile(
        initiallyExpanded: filter.isNotEmpty,
        leading: Icon(Icons.smartphone_outlined,
            size: 20, color: cs.onSurfaceVariant),
        title: Text(
          'Extração #${ext.id} — ${ext.name} (${filtered.length})',
          style: Theme.of(context)
              .textTheme
              .titleSmall
              ?.copyWith(fontWeight: FontWeight.w600),
        ),
        childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        children: [
          const Divider(height: 1),
          const SizedBox(height: 12),
          if (filtered.isEmpty)
            Text(
              'Nenhum campo corresponde ao filtro.',
              style: Theme.of(context)
                  .textTheme
                  .bodySmall
                  ?.copyWith(color: cs.onSurfaceVariant),
            )
          else
            _MetadataKeyValueGrid(entries: filtered),
        ],
      ),
    );
  }
}

/// Clean 2-column responsive grid for technical metadata without nested borders.
class _MetadataKeyValueGrid extends StatelessWidget {
  final List<(String, String)> entries;

  const _MetadataKeyValueGrid({required this.entries});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return LayoutBuilder(
      builder: (context, c) {
        final cols = c.maxWidth >= 560 ? 2 : 1;
        const gap = 16.0;
        final cellW = (c.maxWidth - gap * (cols - 1)) / cols;
        return Wrap(
          spacing: gap,
          runSpacing: 12,
          children: [
            for (final e in entries)
              SizedBox(
                width: cellW,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      e.$1,
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                    ),
                    const SizedBox(height: 2),
                    SelectableText(
                      e.$2.isEmpty ? '—' : e.$2,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            fontWeight: FontWeight.w500,
                          ),
                    ),
                  ],
                ),
              ),
          ],
        );
      },
    );
  }
}
