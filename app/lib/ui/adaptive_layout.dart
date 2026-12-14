import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'app_theme.dart';

/// Material 3 responsive window size classes.
enum AdaptiveWindowClass {
  /// < 640 px: narrow split-screen or compact viewport.
  compact,

  /// 640..1023 px: medium window.
  medium,

  /// 1024..1399 px: standard desktop workstation.
  expanded,

  /// >= 1400 px: wide desktop workstation.
  wide,
}

/// Centralized adaptive layout metrics based on an 8 pt spacing grid.
@immutable
class AdaptiveMetrics {
  final double width;
  final double height;
  final AdaptiveWindowClass windowClass;

  const AdaptiveMetrics._({
    required this.width,
    required this.height,
    required this.windowClass,
  });

  factory AdaptiveMetrics.fromSize(Size size) {
    return AdaptiveMetrics.fromWidth(size.width, height: size.height);
  }

  factory AdaptiveMetrics.fromWidth(double width, {double height = 800}) {
    final AdaptiveWindowClass cls;
    if (width < 640) {
      cls = AdaptiveWindowClass.compact;
    } else if (width < 1024) {
      cls = AdaptiveWindowClass.medium;
    } else if (width < 1400) {
      cls = AdaptiveWindowClass.expanded;
    } else {
      cls = AdaptiveWindowClass.wide;
    }
    return AdaptiveMetrics._(width: width, height: height, windowClass: cls);
  }

  static AdaptiveMetrics of(BuildContext context) {
    return AdaptiveMetrics.fromSize(MediaQuery.sizeOf(context));
  }

  bool get isCompact => windowClass == AdaptiveWindowClass.compact;
  bool get isMedium => windowClass == AdaptiveWindowClass.medium;
  bool get isExpanded => windowClass == AdaptiveWindowClass.expanded;
  bool get isWide => windowClass == AdaptiveWindowClass.wide;

  bool get isAtLeastMedium => width >= 640;
  bool get isAtLeastExpanded => width >= 1024;

  double get pagePadding {
    switch (windowClass) {
      case AdaptiveWindowClass.compact:
        return 16;
      case AdaptiveWindowClass.medium:
        return 20;
      case AdaptiveWindowClass.expanded:
        return 24;
      case AdaptiveWindowClass.wide:
        return 28;
    }
  }

  double get sectionGap => isCompact ? 16 : 24;

  double get cardPadding => isCompact ? 16 : 20;

  double get maxDesktopCanvasWidth => 1480;

  double get maxReadingMeasure => 740;

  bool get supportsVerticalNavRail => width >= 1120;

  bool get supportsThreePane => width >= 1060;

  bool get supportsTwoPane => width >= 820;

  double get inspectorWidth {
    if (width >= 1400) return 420;
    if (width >= 1120) return 380;
    return 330;
  }

  /// Duration that respects platform reduced-motion settings.
  static Duration motion(BuildContext context, [int ms = 180]) {
    if (MediaQuery.disableAnimationsOf(context)) return Duration.zero;
    return Duration(milliseconds: ms);
  }
}

/// 4/8 pt spacing scale.
class AppSpacing {
  static const double xxs = 4;
  static const double xs = 8;
  static const double sm = 12;
  static const double md = 16;
  static const double lg = 20;
  static const double xl = 24;
  static const double xxl = 32;
}

/// Tabular numeral font feature so counters and timestamps stay aligned.
const List<FontFeature> kTabularFigures = [FontFeature.tabularFigures()];

/// Interactive desktop split-pane with a draggable divider and double-click reset.
class AdaptiveResizableSplitPane extends StatefulWidget {
  final Widget primaryPane;
  final Widget secondaryPane;
  final double initialSecondaryWidth;
  final double minSecondaryWidth;
  final double maxSecondaryWidth;
  final double minPrimaryWidth;
  final bool secondaryOnLeft;
  final bool secondaryVisible;

  const AdaptiveResizableSplitPane({
    super.key,
    required this.primaryPane,
    required this.secondaryPane,
    this.initialSecondaryWidth = 380,
    this.minSecondaryWidth = 280,
    this.maxSecondaryWidth = 540,
    this.minPrimaryWidth = 340,
    this.secondaryOnLeft = false,
    this.secondaryVisible = true,
  });

  @override
  State<AdaptiveResizableSplitPane> createState() =>
      _AdaptiveResizableSplitPaneState();
}

class _AdaptiveResizableSplitPaneState
    extends State<AdaptiveResizableSplitPane> {
  late double _secondaryWidth;
  bool _hoveringDivider = false;
  bool _draggingDivider = false;

  @override
  void initState() {
    super.initState();
    _secondaryWidth = widget.initialSecondaryWidth;
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.secondaryVisible) {
      return widget.primaryPane;
    }

    final cs = Theme.of(context).colorScheme;

    return LayoutBuilder(
      builder: (context, constraints) {
        final totalW = constraints.maxWidth;
        const dividerW = 9.0;
        final availableMax =
            (totalW - widget.minPrimaryWidth - dividerW).clamp(
          widget.minSecondaryWidth,
          widget.maxSecondaryWidth,
        );
        final effectiveMin = widget.minSecondaryWidth <= availableMax
            ? widget.minSecondaryWidth
            : availableMax;
        final clampedWidth = _secondaryWidth.clamp(effectiveMin, availableMax);

        final divider = MouseRegion(
          cursor: SystemMouseCursors.resizeColumn,
          onEnter: (_) => setState(() => _hoveringDivider = true),
          onExit: (_) => setState(() => _hoveringDivider = false),
          child: GestureDetector(
            behavior: HitTestBehavior.translucent,
            onHorizontalDragStart: (_) =>
                setState(() => _draggingDivider = true),
            onHorizontalDragEnd: (_) =>
                setState(() => _draggingDivider = false),
            onHorizontalDragCancel: () =>
                setState(() => _draggingDivider = false),
            onHorizontalDragUpdate: (details) {
              setState(() {
                final delta = widget.secondaryOnLeft
                    ? details.delta.dx
                    : -details.delta.dx;
                _secondaryWidth =
                    (clampedWidth + delta).clamp(effectiveMin, availableMax);
              });
            },
            onDoubleTap: () {
              setState(() {
                _secondaryWidth = widget.initialSecondaryWidth
                    .clamp(effectiveMin, availableMax);
              });
            },
            child: Tooltip(
              message: 'Arraste para redimensionar · Duplo clique para restaurar',
              waitDuration: const Duration(milliseconds: 600),
              child: SizedBox(
                width: dividerW,
                child: Center(
                  child: AnimatedContainer(
                    duration: AdaptiveMetrics.motion(context, 120),
                    width: _draggingDivider || _hoveringDivider ? 3 : 1,
                    decoration: BoxDecoration(
                      color: _draggingDivider
                          ? cs.primary
                          : _hoveringDivider
                              ? cs.primary.withValues(alpha: 0.55)
                              : cs.outlineVariant,
                      borderRadius: BorderRadius.circular(2),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );

        final secondaryBox = SizedBox(
          width: clampedWidth,
          child: widget.secondaryPane,
        );

        return Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: widget.secondaryOnLeft
              ? [secondaryBox, divider, Expanded(child: widget.primaryPane)]
              : [Expanded(child: widget.primaryPane), divider, secondaryBox],
        );
      },
    );
  }
}

/// Consistent header bar for desktop panes.
class PaneHeaderBar extends StatelessWidget {
  final String title;
  final String? subtitle;
  final IconData? icon;
  final Widget? trailing;

  const PaneHeaderBar({
    super.key,
    required this.title,
    this.subtitle,
    this.icon,
    this.trailing,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Material(
      color: cs.surfaceContainerLow,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            child: Row(
              children: [
                if (icon != null) ...[
                  Icon(icon, size: 18, color: cs.onSurfaceVariant),
                  const SizedBox(width: 8),
                ],
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        title,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: Theme.of(context).textTheme.titleSmall?.copyWith(
                              fontWeight: FontWeight.w600,
                            ),
                      ),
                      if (subtitle != null && subtitle!.isNotEmpty)
                        Text(
                          subtitle!,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                color: cs.onSurfaceVariant,
                              ),
                        ),
                    ],
                  ),
                ),
                if (trailing != null) ...[
                  const SizedBox(width: 8),
                  trailing!,
                ],
              ],
            ),
          ),
          const Divider(height: 1),
        ],
      ),
    );
  }
}

/// Clean section header with optional trailing action.
class SectionHeader extends StatelessWidget {
  final String title;
  final String? subtitle;
  final Widget? trailing;

  const SectionHeader({
    super.key,
    required this.title,
    this.subtitle,
    this.trailing,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final titleWidget = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          title,
          style: Theme.of(context).textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
        ),
        if (subtitle != null && subtitle!.isNotEmpty) ...[
          const SizedBox(height: 2),
          Text(
            subtitle!,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: cs.onSurfaceVariant,
                ),
          ),
        ],
      ],
    );

    if (trailing == null) return titleWidget;

    return LayoutBuilder(
      builder: (context, constraints) {
        if (constraints.maxWidth < 460) {
          return Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              titleWidget,
              const SizedBox(height: 8),
              trailing!,
            ],
          );
        }
        return Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          children: [
            Expanded(child: titleWidget),
            const SizedBox(width: 12),
            trailing!,
          ],
        );
      },
    );
  }
}

/// Understated Material 3 tonal badge reserved strictly for semantic status labels
/// (e.g., severity levels, integrity status, M < C, Pós-apreensão).
class SemanticBadge extends StatelessWidget {
  final String label;
  final Color backgroundColor;
  final Color foregroundColor;
  final IconData? icon;
  final bool compact;

  const SemanticBadge({
    super.key,
    required this.label,
    required this.backgroundColor,
    required this.foregroundColor,
    this.icon,
    this.compact = false,
  });

  @override
  Widget build(BuildContext context) {
    final textStyle = compact
        ? Theme.of(context).textTheme.labelSmall
        : Theme.of(context).textTheme.labelMedium;

    return Container(
      padding: EdgeInsets.symmetric(
        horizontal: compact ? 8 : 10,
        vertical: compact ? 3 : 4,
      ),
      decoration: BoxDecoration(
        color: backgroundColor,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (icon != null) ...[
            Icon(icon, size: compact ? 13 : 15, color: foregroundColor),
            const SizedBox(width: 5),
          ],
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: textStyle?.copyWith(
                color: foregroundColor,
                fontWeight: FontWeight.w600,
                fontFeatures: kTabularFigures,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Copy icon button with brief checkmark feedback and optional SnackBar.
class CopyIconButton extends StatefulWidget {
  final String textToCopy;
  final String tooltip;
  final String? snackbarMessage;
  final double iconSize;

  const CopyIconButton({
    super.key,
    required this.textToCopy,
    required this.tooltip,
    this.snackbarMessage,
    this.iconSize = 16,
  });

  @override
  State<CopyIconButton> createState() => _CopyIconButtonState();
}

class _CopyIconButtonState extends State<CopyIconButton> {
  bool _copied = false;

  Future<void> _handleCopy() async {
    await Clipboard.setData(ClipboardData(text: widget.textToCopy));
    if (!mounted) return;
    setState(() => _copied = true);
    if (widget.snackbarMessage != null) {
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            behavior: SnackBarBehavior.floating,
            content: Text(widget.snackbarMessage!),
            duration: const Duration(milliseconds: 1600),
          ),
        );
    }
    await Future<void>.delayed(const Duration(milliseconds: 1600));
    if (mounted) setState(() => _copied = false);
  }

  @override
  Widget build(BuildContext context) {
    final fc = ForensicColors.of(context);
    return IconButton(
      tooltip: _copied ? 'Copiado' : widget.tooltip,
      visualDensity: VisualDensity.compact,
      icon: AnimatedSwitcher(
        duration: AdaptiveMetrics.motion(context, 150),
        child: Icon(
          _copied ? Icons.check_rounded : Icons.copy_outlined,
          key: ValueKey(_copied),
          size: widget.iconSize,
          color: _copied ? fc.ok : null,
        ),
      ),
      onPressed: _handleCopy,
    );
  }
}

/// Clean Material 3 empty state with optional recovery action.
class ForensicEmptyState extends StatelessWidget {
  final IconData icon;
  final String title;
  final String? description;
  final String? actionLabel;
  final VoidCallback? onAction;
  final Color? iconColor;

  const ForensicEmptyState({
    super.key,
    required this.icon,
    required this.title,
    this.description,
    this.actionLabel,
    this.onAction,
    this.iconColor,
  });

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 400),
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                icon,
                size: 36,
                color: iconColor ?? cs.onSurfaceVariant,
              ),
              const SizedBox(height: 12),
              Text(
                title,
                textAlign: TextAlign.center,
                style: Theme.of(context).textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
              ),
              if (description != null && description!.isNotEmpty) ...[
                const SizedBox(height: 6),
                Text(
                  description!,
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: cs.onSurfaceVariant,
                      ),
                ),
              ],
              if (actionLabel != null && onAction != null) ...[
                const SizedBox(height: 16),
                OutlinedButton(
                  onPressed: onAction,
                  child: Text(actionLabel!),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// Subtle loading placeholder row.
class SkeletonListTile extends StatelessWidget {
  const SkeletonListTile({super.key});

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final bar = cs.surfaceContainerHighest;
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          FractionallySizedBox(
            widthFactor: 0.55,
            child: Container(
              height: 12,
              decoration: BoxDecoration(
                color: bar,
                borderRadius: BorderRadius.circular(4),
              ),
            ),
          ),
          const SizedBox(height: 8),
          FractionallySizedBox(
            widthFactor: 0.82,
            child: Container(
              height: 10,
              decoration: BoxDecoration(
                color: cs.surfaceContainerHigh,
                borderRadius: BorderRadius.circular(4),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Presents an inspector pane as a Material 3 modal bottom sheet on compact/medium viewports.
Future<void> showAdaptiveInspectorSheet({
  required BuildContext context,
  required String title,
  required Widget child,
}) {
  final size = MediaQuery.sizeOf(context);
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    constraints: BoxConstraints(
      maxWidth: 720,
      maxHeight: size.height * 0.86,
    ),
    builder: (ctx) {
      return Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 0, 8, 8),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    title,
                    style: Theme.of(ctx).textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                IconButton(
                  tooltip: 'Fechar',
                  icon: const Icon(Icons.close),
                  onPressed: () => Navigator.pop(ctx),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          Expanded(child: child),
        ],
      );
    },
  );
}
