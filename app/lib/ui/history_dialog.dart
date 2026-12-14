import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

import '../models/models.dart';
import '../services/history_store.dart';
import '../utils/forensic_helpers.dart';
import 'adaptive_layout.dart';
import 'app_theme.dart';

class HistoryDialog extends StatefulWidget {
  final HistoryStore historyStore;
  final void Function(String dbPath) onOpenCase;

  const HistoryDialog({
    super.key,
    required this.historyStore,
    required this.onOpenCase,
  });

  @override
  State<HistoryDialog> createState() => _HistoryDialogState();
}

class _HistoryDialogState extends State<HistoryDialog> {
  final _searchCtrl = TextEditingController();
  List<HistoryEntry> _entries = const [];
  bool _loading = true;
  String? _error;
  String _query = '';

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final list = await widget.historyStore.listCases();
      if (!mounted) return;
      setState(() {
        _entries = list;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _deleteOne(HistoryEntry entry) async {
    await widget.historyStore.deleteCase(entry.dbPath);
    await _load();
  }

  Future<void> _clearAll() async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Limpar histórico'),
        content: const Text(
          'Excluir todos os arquivos de caso (.ufdr.db) salvos localmente?',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancelar'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Excluir todos'),
          ),
        ],
      ),
    );
    if (confirm != true) return;
    await widget.historyStore.clearHistory();
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    final df = DateFormat('dd/MM/yyyy HH:mm');
    final size = MediaQuery.sizeOf(context);
    final cs = Theme.of(context).colorScheme;
    final fc = ForensicColors.of(context);
    final dialogW = (size.width - 32).clamp(280.0, 740.0);
    final dialogH = (size.height - 160).clamp(260.0, 520.0);
    final compact = dialogW < 480;

    final q = _query.toLowerCase();
    final filtered = q.isEmpty
        ? _entries
        : _entries.where((e) {
            final title = e.meta.displayTitle.toLowerCase();
            final file = p.basename(e.dbPath).toLowerCase();
            final client = e.meta.clientName.toLowerCase();
            return title.contains(q) || file.contains(q) || client.contains(q);
          }).toList();

    return Dialog(
      insetPadding: const EdgeInsets.all(16),
      child: SizedBox(
        width: dialogW,
        height: dialogH,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(20, 16, 12, 12),
              child: Wrap(
                spacing: 8,
                runSpacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                alignment: WrapAlignment.spaceBetween,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(Icons.history, size: 20, color: cs.onSurfaceVariant),
                      const SizedBox(width: 8),
                      Text(
                        'Histórico de casos',
                        style: Theme.of(context).textTheme.titleMedium?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                      ),
                    ],
                  ),
                  Wrap(
                    spacing: 4,
                    children: [
                      TextButton.icon(
                        onPressed: () =>
                            widget.historyStore.openCasesFolderInExplorer(),
                        icon: const Icon(Icons.folder_open_outlined, size: 16),
                        label: const Text('Abrir pasta'),
                      ),
                      if (_entries.isNotEmpty)
                        TextButton.icon(
                          onPressed: _clearAll,
                          icon: const Icon(Icons.delete_sweep_outlined, size: 16),
                          label: const Text('Limpar'),
                        ),
                    ],
                  ),
                ],
              ),
            ),
            if (_entries.length >= 3)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                child: TextField(
                  controller: _searchCtrl,
                  onChanged: (v) => setState(() => _query = v.trim()),
                  decoration: InputDecoration(
                    isDense: true,
                    prefixIcon: const Icon(Icons.search, size: 18),
                    hintText: 'Filtrar casos salvos por nome ou arquivo...',
                    suffixIcon: _query.isNotEmpty
                        ? IconButton(
                            tooltip: 'Limpar busca',
                            icon: const Icon(Icons.clear, size: 18),
                            onPressed: () {
                              _searchCtrl.clear();
                              setState(() => _query = '');
                            },
                          )
                        : null,
                  ),
                ),
              ),
            const Divider(height: 1),
            Expanded(
              child: _loading
                  ? ListView.separated(
                      itemCount: 4,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (_, _) => const SkeletonListTile(),
                    )
                  : _error != null
                      ? ForensicEmptyState(
                          icon: Icons.error_outline,
                          iconColor: fc.critical,
                          title: 'Não foi possível carregar o histórico',
                          description: _error,
                          actionLabel: 'Tentar novamente',
                          onAction: _load,
                        )
                      : _entries.isEmpty
                          ? const ForensicEmptyState(
                              icon: Icons.description_outlined,
                              title: 'Nenhum caso salvo no histórico local',
                              description:
                                  'Os casos processados ficam salvos localmente em arquivos .ufdr.db para reabertura instantânea.',
                            )
                          : filtered.isEmpty
                              ? ForensicEmptyState(
                                  icon: Icons.search_off_outlined,
                                  title: 'Nenhum caso encontrado',
                                  description:
                                      'Nenhum item corresponde a "$_query".',
                                  actionLabel: 'Limpar filtro',
                                  onAction: () {
                                    _searchCtrl.clear();
                                    setState(() => _query = '');
                                  },
                                )
                              : ListView.separated(
                                  itemCount: filtered.length,
                                  separatorBuilder: (_, _) =>
                                      const Divider(height: 1),
                                  itemBuilder: (context, idx) {
                                    final e = filtered[idx];
                                    final meta = e.meta;
                                    return ListTile(
                                      leading: Icon(
                                        Icons.description_outlined,
                                        color: cs.onSurfaceVariant,
                                      ),
                                      title: Text(
                                        meta.displayTitle,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontWeight: FontWeight.w500,
                                        ),
                                      ),
                                      subtitle: Text(
                                        '${p.basename(e.dbPath)} · ${formatFileSize(e.fileSizeBytes)} · '
                                        'Apreensão: ${meta.cutoffUtc.isEmpty ? "—" : formatLocalTimestamp(meta.cutoffUtc, meta.timezoneOffset, includeTz: false)} · '
                                        'Salvo em ${df.format(e.modifiedAt)}',
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                      trailing: Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          if (!compact)
                                            TextButton(
                                              onPressed: () {
                                                Navigator.pop(context);
                                                widget.onOpenCase(e.dbPath);
                                              },
                                              child: const Text('Abrir'),
                                            ),
                                          IconButton(
                                            tooltip: 'Excluir do histórico',
                                            icon: const Icon(
                                              Icons.delete_outline,
                                              size: 19,
                                            ),
                                            onPressed: () => _deleteOne(e),
                                          ),
                                        ],
                                      ),
                                      onTap: () {
                                        Navigator.pop(context);
                                        widget.onOpenCase(e.dbPath);
                                      },
                                    );
                                  },
                                ),
            ),
            const Divider(height: 1),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: [
                  TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: const Text('Fechar'),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
