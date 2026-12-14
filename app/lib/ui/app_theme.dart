import 'package:material_ui/material_ui.dart';

/// Semantic status color roles for forensic findings and integrity checks,
/// complementing Material 3's [ColorScheme].
@immutable
class ForensicColors extends ThemeExtension<ForensicColors> {
  final Color critical;
  final Color criticalContainer;
  final Color onCriticalContainer;

  final Color high;
  final Color highContainer;
  final Color onHighContainer;

  final Color medium;
  final Color mediumContainer;
  final Color onMediumContainer;

  final Color ok;
  final Color okContainer;
  final Color onOkContainer;

  const ForensicColors({
    required this.critical,
    required this.criticalContainer,
    required this.onCriticalContainer,
    required this.high,
    required this.highContainer,
    required this.onHighContainer,
    required this.medium,
    required this.mediumContainer,
    required this.onMediumContainer,
    required this.ok,
    required this.okContainer,
    required this.onOkContainer,
  });

  static const light = ForensicColors(
    critical: Color(0xFFB42318),
    criticalContainer: Color(0xFFFEECEB),
    onCriticalContainer: Color(0xFF7A271A),
    high: Color(0xFFB54708),
    highContainer: Color(0xFFFFF4E5),
    onHighContainer: Color(0xFF7A2E0E),
    medium: Color(0xFF1D4ED8),
    mediumContainer: Color(0xFFEBF3FF),
    onMediumContainer: Color(0xFF1E3A8A),
    ok: Color(0xFF067647),
    okContainer: Color(0xFFEAFBF1),
    onOkContainer: Color(0xFF054F31),
  );

  static const dark = ForensicColors(
    critical: Color(0xFFF97066),
    criticalContainer: Color(0xFF381A1D),
    onCriticalContainer: Color(0xFFFECDCA),
    high: Color(0xFFFDB022),
    highContainer: Color(0xFF35240F),
    onHighContainer: Color(0xFFFEDF89),
    medium: Color(0xFF60A5FA),
    mediumContainer: Color(0xFF162945),
    onMediumContainer: Color(0xFFBFDBFE),
    ok: Color(0xFF47CD89),
    okContainer: Color(0xFF112E20),
    onOkContainer: Color(0xFFABEFC6),
  );

  static ForensicColors of(BuildContext context) {
    return Theme.of(context).extension<ForensicColors>() ??
        (Theme.of(context).brightness == Brightness.dark ? dark : light);
  }

  Color colorForSeverity(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return critical;
      case 'high':
        return high;
      case 'medium':
        return medium;
      default:
        return ok;
    }
  }

  Color containerForSeverity(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return criticalContainer;
      case 'high':
        return highContainer;
      case 'medium':
        return mediumContainer;
      default:
        return okContainer;
    }
  }

  Color onContainerForSeverity(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return onCriticalContainer;
      case 'high':
        return onHighContainer;
      case 'medium':
        return onMediumContainer;
      default:
        return onOkContainer;
    }
  }

  @override
  ForensicColors copyWith({
    Color? critical,
    Color? criticalContainer,
    Color? onCriticalContainer,
    Color? high,
    Color? highContainer,
    Color? onHighContainer,
    Color? medium,
    Color? mediumContainer,
    Color? onMediumContainer,
    Color? ok,
    Color? okContainer,
    Color? onOkContainer,
  }) {
    return ForensicColors(
      critical: critical ?? this.critical,
      criticalContainer: criticalContainer ?? this.criticalContainer,
      onCriticalContainer: onCriticalContainer ?? this.onCriticalContainer,
      high: high ?? this.high,
      highContainer: highContainer ?? this.highContainer,
      onHighContainer: onHighContainer ?? this.onHighContainer,
      medium: medium ?? this.medium,
      mediumContainer: mediumContainer ?? this.mediumContainer,
      onMediumContainer: onMediumContainer ?? this.onMediumContainer,
      ok: ok ?? this.ok,
      okContainer: okContainer ?? this.okContainer,
      onOkContainer: onOkContainer ?? this.onOkContainer,
    );
  }

  @override
  ForensicColors lerp(covariant ThemeExtension<ForensicColors>? other, double t) {
    if (other is! ForensicColors) return this;
    return ForensicColors(
      critical: Color.lerp(critical, other.critical, t)!,
      criticalContainer:
          Color.lerp(criticalContainer, other.criticalContainer, t)!,
      onCriticalContainer:
          Color.lerp(onCriticalContainer, other.onCriticalContainer, t)!,
      high: Color.lerp(high, other.high, t)!,
      highContainer: Color.lerp(highContainer, other.highContainer, t)!,
      onHighContainer: Color.lerp(onHighContainer, other.onHighContainer, t)!,
      medium: Color.lerp(medium, other.medium, t)!,
      mediumContainer: Color.lerp(mediumContainer, other.mediumContainer, t)!,
      onMediumContainer:
          Color.lerp(onMediumContainer, other.onMediumContainer, t)!,
      ok: Color.lerp(ok, other.ok, t)!,
      okContainer: Color.lerp(okContainer, other.okContainer, t)!,
      onOkContainer: Color.lerp(onOkContainer, other.onOkContainer, t)!,
    );
  }
}

class AppTheme {
  static const _seed = Color(0xFF1D3E66);

  static ThemeData light() {
    final colorScheme = ColorScheme.fromSeed(
      seedColor: _seed,
      brightness: Brightness.light,
    );
    return _buildTheme(colorScheme, ForensicColors.light);
  }

  static ThemeData dark() {
    final colorScheme = ColorScheme.fromSeed(
      seedColor: _seed,
      brightness: Brightness.dark,
    );
    return _buildTheme(colorScheme, ForensicColors.dark);
  }

  static ThemeData _buildTheme(ColorScheme cs, ForensicColors forensic) {
    final isDark = cs.brightness == Brightness.dark;
    final textTheme =
        (isDark ? Typography.material2021().white : Typography.material2021().black)
            .apply(
      bodyColor: cs.onSurface,
      displayColor: cs.onSurface,
    );

    return ThemeData(
      useMaterial3: true,
      colorScheme: cs,
      textTheme: textTheme,
      scaffoldBackgroundColor: cs.surface,
      visualDensity: VisualDensity.standard,
      extensions: [forensic],
      appBarTheme: AppBarTheme(
        backgroundColor: cs.surfaceContainerLowest,
        foregroundColor: cs.onSurface,
        elevation: 0,
        scrolledUnderElevation: 0,
        surfaceTintColor: Colors.transparent,
        titleSpacing: 16,
        shape: Border(
          bottom: BorderSide(color: cs.outlineVariant),
        ),
      ),
      cardTheme: CardThemeData(
        color: cs.surfaceContainerLowest,
        elevation: 0,
        margin: EdgeInsets.zero,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: cs.outlineVariant),
        ),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: cs.surfaceContainerHigh,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: cs.surfaceContainerLowest,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: cs.outlineVariant),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: cs.outlineVariant),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: BorderSide(color: cs.primary, width: 2),
        ),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 14,
          vertical: 12,
        ),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: cs.surfaceContainerLowest,
        indicatorColor: cs.secondaryContainer,
        selectedIconTheme: IconThemeData(
          color: cs.onSecondaryContainer,
          size: 20,
        ),
        unselectedIconTheme: IconThemeData(
          color: cs.onSurfaceVariant,
          size: 20,
        ),
        selectedLabelTextStyle: textTheme.labelLarge?.copyWith(
          color: cs.onSurface,
          fontWeight: FontWeight.w600,
        ),
        unselectedLabelTextStyle: textTheme.labelLarge?.copyWith(
          color: cs.onSurfaceVariant,
          fontWeight: FontWeight.w500,
        ),
      ),
      tabBarTheme: TabBarThemeData(
        dividerColor: Colors.transparent,
        indicatorSize: TabBarIndicatorSize.label,
        labelStyle: textTheme.labelLarge?.copyWith(fontWeight: FontWeight.w600),
        unselectedLabelStyle: textTheme.labelLarge?.copyWith(
          fontWeight: FontWeight.w500,
        ),
      ),
      listTileTheme: ListTileThemeData(
        selectedTileColor: cs.secondaryContainer.withValues(
          alpha: isDark ? 0.45 : 0.65,
        ),
        selectedColor: cs.onSecondaryContainer,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
      expansionTileTheme: ExpansionTileThemeData(
        shape: const Border(),
        collapsedShape: const Border(),
        iconColor: cs.onSurfaceVariant,
        collapsedIconColor: cs.onSurfaceVariant,
      ),
      dividerTheme: DividerThemeData(
        color: cs.outlineVariant,
        thickness: 1,
        space: 1,
      ),
      chipTheme: ChipThemeData(
        side: BorderSide(color: cs.outlineVariant),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
        ),
      ),
      tooltipTheme: TooltipThemeData(
        waitDuration: const Duration(milliseconds: 350),
        decoration: BoxDecoration(
          color: cs.inverseSurface,
          borderRadius: BorderRadius.circular(6),
        ),
        textStyle: textTheme.bodySmall?.copyWith(
          color: cs.onInverseSurface,
        ),
      ),
      snackBarTheme: const SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
      ),
      scrollbarTheme: ScrollbarThemeData(
        radius: const Radius.circular(8),
        thickness: const WidgetStatePropertyAll(7),
        thumbColor: WidgetStatePropertyAll(
          cs.onSurfaceVariant.withValues(alpha: 0.28),
        ),
      ),
    );
  }
}
