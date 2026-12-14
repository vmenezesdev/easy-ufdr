import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'state/app_controller.dart';
import 'ui/adaptive_layout.dart';
import 'ui/app_theme.dart';
import 'ui/history_dialog.dart';
import 'ui/intake_screen.dart';
import 'ui/progress_overlay.dart';
import 'ui/report_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final controller = AppController();
  controller.initialize();
  runApp(UfdrAnalyzerApp(controller: controller));
}

class UfdrAnalyzerApp extends StatelessWidget {
  final AppController controller;

  const UfdrAnalyzerApp({super.key, required this.controller});

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: controller,
      builder: (context, _) {
        return MaterialApp(
          title: 'EasyUFDR · Triagem Jurídica e Perícia Digital',
          debugShowCheckedModeBanner: false,
          themeMode: controller.themeMode,
          theme: AppTheme.light(),
          darkTheme: AppTheme.dark(),
          home: _AppShell(controller: controller),
        );
      },
    );
  }
}

class _AppShell extends StatefulWidget {
  final AppController controller;

  const _AppShell({required this.controller});

  @override
  State<_AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<_AppShell> {
  String? _shownNotification;

  Future<void> _openDbFile() async {
    if (widget.controller.isRunningTask) return;
    const typeGroup = XTypeGroup(
      label: 'Caso salvo (.ufdr.db)',
      extensions: ['db'],
    );
    final file = await openFile(acceptedTypeGroups: [typeGroup]);
    if (file == null) return;
    await widget.controller.openCaseDb(file.path);
  }

  Future<void> _openHistory() async {
    if (widget.controller.isRunningTask) return;
    await showDialog<void>(
      context: context,
      builder: (_) => HistoryDialog(
        historyStore: widget.controller.historyStore,
        onOpenCase: (dbPath) => widget.controller.openCaseDb(dbPath),
      ),
    );
    if (mounted) {
      await widget.controller.refreshRecentCases();
    }
  }

  void _goToIntake() {
    if (widget.controller.isRunningTask) return;
    if (widget.controller.currentView != AppView.intake) {
      widget.controller.goToIntake();
    }
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    return ListenableBuilder(
      listenable: ctrl,
      builder: (context, _) {
        final notif = ctrl.lastNotification;
        if (notif != null && notif != _shownNotification) {
          _shownNotification = notif;
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (!mounted) return;
            ScaffoldMessenger.of(context)
              ..hideCurrentSnackBar()
              ..showSnackBar(
                SnackBar(
                  behavior: SnackBarBehavior.floating,
                  content: Text(notif),
                  backgroundColor: ctrl.lastNotificationIsError
                      ? Theme.of(context).colorScheme.error
                      : null,
                ),
              );
            ctrl.clearNotification();
            _shownNotification = null;
          });
        }

        final cs = Theme.of(context).colorScheme;
        final isDark = Theme.of(context).brightness == Brightness.dark;
        final isOnReport = ctrl.currentView == AppView.report;
        final layout = AdaptiveMetrics.of(context);
        final historyCount = ctrl.recentCases.length;

        return CallbackShortcuts(
          bindings: <ShortcutActivator, VoidCallback>{
            const SingleActivator(LogicalKeyboardKey.keyO, control: true):
                _openDbFile,
            const SingleActivator(LogicalKeyboardKey.keyH, control: true):
                _openHistory,
            const SingleActivator(LogicalKeyboardKey.keyN, control: true):
                _goToIntake,
          },
          child: Focus(
            autofocus: true,
            child: Scaffold(
              appBar: AppBar(
                toolbarHeight: layout.isCompact ? 56 : 60,
                title: InkWell(
                  onTap: isOnReport && !ctrl.isRunningTask ? _goToIntake : null,
                  borderRadius: BorderRadius.circular(8),
                  child: Padding(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 4, vertical: 4),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          Icons.verified_user_outlined,
                          size: 22,
                          color: cs.primary,
                        ),
                        const SizedBox(width: 10),
                        Flexible(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Text(
                                'EasyUFDR',
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context)
                                    .textTheme
                                    .titleMedium
                                    ?.copyWith(fontWeight: FontWeight.w600),
                              ),
                              if (!layout.isCompact)
                                Text(
                                  ctrl.engineInitError != null
                                      ? 'Motor forense indisponível'
                                      : 'Triagem Jurídica e Perícia Digital',
                                  overflow: TextOverflow.ellipsis,
                                  style: Theme.of(context)
                                      .textTheme
                                      .labelSmall
                                      ?.copyWith(
                                        color: ctrl.engineInitError != null
                                            ? cs.error
                                            : cs.onSurfaceVariant,
                                      ),
                                ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
                actions: _buildAdaptiveActions(
                  context: context,
                  ctrl: ctrl,
                  layout: layout,
                  isDark: isDark,
                  isOnReport: isOnReport,
                  historyCount: historyCount,
                ),
              ),
              body: Stack(
                children: [
                  AnimatedSwitcher(
                    duration: AdaptiveMetrics.motion(context, 200),
                    child: ctrl.currentView == AppView.intake
                        ? IntakeScreen(
                            key: const ValueKey('intake'),
                            controller: ctrl,
                          )
                        : ReportScreen(
                            key: ValueKey(
                              'report-${ctrl.activeSummary?.dbPath ?? ""}',
                            ),
                            controller: ctrl,
                          ),
                  ),
                  if (ctrl.isRunningTask)
                    ProgressOverlay(
                      title: ctrl.taskTitle,
                      progress: ctrl.lastProgress,
                      speedMBps: ctrl.currentSpeedMBps,
                      onCancel: ctrl.cancelActiveTask,
                    ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  List<Widget> _buildAdaptiveActions({
    required BuildContext context,
    required AppController ctrl,
    required AdaptiveMetrics layout,
    required bool isDark,
    required bool isOnReport,
    required int historyCount,
  }) {
    final themeButton = IconButton(
      tooltip: isDark ? 'Tema claro' : 'Tema escuro',
      icon: Icon(
        isDark ? Icons.light_mode_outlined : Icons.dark_mode_outlined,
      ),
      onPressed: ctrl.toggleThemeMode,
    );

    if (layout.isCompact) {
      return [
        if (isOnReport)
          IconButton(
            tooltip: 'Nova análise (Ctrl+N)',
            icon: const Icon(Icons.add_circle_outline),
            onPressed: ctrl.isRunningTask ? null : _goToIntake,
          ),
        themeButton,
        PopupMenuButton<String>(
          tooltip: 'Mais opções',
          icon: const Icon(Icons.more_vert),
          onSelected: (value) {
            switch (value) {
              case 'new':
                _goToIntake();
              case 'open_db':
                _openDbFile();
              case 'history':
                _openHistory();
            }
          },
          itemBuilder: (_) => [
            if (isOnReport)
              const PopupMenuItem(
                value: 'new',
                child: ListTile(
                  dense: true,
                  leading: Icon(Icons.add_circle_outline),
                  title: Text('Nova análise'),
                ),
              ),
            const PopupMenuItem(
              value: 'open_db',
              child: ListTile(
                dense: true,
                leading: Icon(Icons.folder_open_outlined),
                title: Text('Abrir caso (.ufdr.db)'),
              ),
            ),
            PopupMenuItem(
              value: 'history',
              child: ListTile(
                dense: true,
                leading: const Icon(Icons.history),
                title: Text(
                  historyCount > 0 ? 'Histórico ($historyCount)' : 'Histórico',
                ),
              ),
            ),
          ],
        ),
        const SizedBox(width: 4),
      ];
    }

    if (layout.isMedium) {
      return [
        if (isOnReport)
          IconButton(
            tooltip: 'Nova análise (Ctrl+N)',
            icon: const Icon(Icons.add_circle_outline),
            onPressed: ctrl.isRunningTask ? null : _goToIntake,
          ),
        IconButton(
          tooltip: 'Abrir caso (.ufdr.db) (Ctrl+O)',
          icon: const Icon(Icons.folder_open_outlined),
          onPressed: ctrl.isRunningTask ? null : _openDbFile,
        ),
        Badge(
          isLabelVisible: historyCount > 0,
          label: Text('$historyCount'),
          offset: const Offset(-4, 4),
          child: IconButton(
            tooltip: 'Histórico de casos (Ctrl+H)',
            icon: const Icon(Icons.history),
            onPressed: ctrl.isRunningTask ? null : _openHistory,
          ),
        ),
        const SizedBox(width: 2),
        themeButton,
        const SizedBox(width: 8),
      ];
    }

    return [
      if (isOnReport)
        Tooltip(
          message: 'Voltar para nova análise (Ctrl+N)',
          child: TextButton.icon(
            onPressed: ctrl.isRunningTask ? null : _goToIntake,
            icon: const Icon(Icons.add_circle_outline, size: 18),
            label: const Text('Nova análise'),
          ),
        ),
      Tooltip(
        message: 'Abrir caso salvo (.ufdr.db) (Ctrl+O)',
        child: TextButton.icon(
          onPressed: ctrl.isRunningTask ? null : _openDbFile,
          icon: const Icon(Icons.folder_open_outlined, size: 18),
          label: const Text('Abrir caso (.ufdr.db)'),
        ),
      ),
      Tooltip(
        message: 'Ver histórico local (Ctrl+H)',
        child: TextButton.icon(
          onPressed: ctrl.isRunningTask ? null : _openHistory,
          icon: const Icon(Icons.history, size: 18),
          label: Text(
            historyCount > 0 ? 'Histórico ($historyCount)' : 'Histórico',
          ),
        ),
      ),
      const SizedBox(width: 4),
      themeButton,
      const SizedBox(width: 10),
    ];
  }
}
