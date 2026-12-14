import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import 'adaptive_layout.dart';

class ProgressOverlay extends StatelessWidget {
  final String title;
  final ProgressEvent? progress;
  final double speedMBps;
  final VoidCallback onCancel;

  const ProgressOverlay({
    super.key,
    required this.title,
    required this.progress,
    required this.speedMBps,
    required this.onCancel,
  });

  String _stageLabel(String stage) {
    switch (stage) {
      case 'open':
        return 'Etapa 1 de 4 · Abrindo arquivo da extração';
      case 'hash_container':
        return 'Etapa 2 de 4 · Calculando integridade (SHA-256)';
      case 'parse':
        return 'Etapa 3 de 4 · Analisando inconsistências no XML';
      case 'index':
        return 'Etapa 4 de 4 · Indexando evidências para consulta';
      case 'done':
        return 'Verificação concluída';
      default:
        return 'Preparando análise...';
    }
  }

  String _formatElapsed(int ms) {
    final sec = ms ~/ 1000;
    final mins = sec ~/ 60;
    final rem = sec % 60;
    if (mins > 0) return '${mins}m ${rem.toString().padLeft(2, '0')}s';
    return '${(ms / 1000.0).toStringAsFixed(1)}s';
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final ev = progress;
    final stage = ev?.stage ?? 'open';
    final pct = (ev?.pct ?? 0).clamp(0, 100);
    final mbRead = (ev?.bytesRead ?? 0) / (1024 * 1024);
    final mbTotal = (ev?.bytesTotal ?? 0) / (1024 * 1024);

    final readLabel =
        '${mbTotal > 0 ? "${mbRead.toStringAsFixed(1)} / ${mbTotal.toStringAsFixed(1)} MB" : "${mbRead.toStringAsFixed(1)} MB"}'
        '${speedMBps > 0 ? " (${speedMBps.toStringAsFixed(1)} MB/s)" : ""}';

    final metrics = [
      ('Leitura', readLabel),
      ('Tempo decorrido', _formatElapsed(ev?.elapsedMs ?? 0)),
      (
        'Arquivos',
        '${ev?.filesKept ?? 0} retidos / ${ev?.filesSeen ?? 0} lidos',
      ),
      (
        'Registros',
        '${ev?.modelsKept ?? 0} retidos / ${ev?.modelsSeen ?? 0} lidos',
      ),
    ];

    return ColoredBox(
      color: Colors.black54,
      child: Center(
        child: Dialog(
          insetPadding: const EdgeInsets.all(16),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          title,
                          overflow: TextOverflow.ellipsis,
                          style: Theme.of(context)
                              .textTheme
                              .titleMedium
                              ?.copyWith(fontWeight: FontWeight.w600),
                        ),
                      ),
                      const SizedBox(width: 12),
                      Text(
                        '$pct%',
                        style: Theme.of(context).textTheme.titleMedium?.copyWith(
                              color: cs.primary,
                              fontWeight: FontWeight.w600,
                              fontFeatures: kTabularFigures,
                            ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  Text(
                    _stageLabel(stage),
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          fontWeight: FontWeight.w500,
                        ),
                  ),
                  const SizedBox(height: 8),
                  LinearProgressIndicator(
                    minHeight: 6,
                    borderRadius: BorderRadius.circular(4),
                    value: pct > 0 ? pct / 100.0 : null,
                  ),
                  if (ev?.message.isNotEmpty == true) ...[
                    const SizedBox(height: 8),
                    Text(
                      ev!.message,
                      style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: cs.onSurfaceVariant,
                          ),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                  const SizedBox(height: 16),
                  const Divider(height: 1),
                  const SizedBox(height: 12),
                  LayoutBuilder(
                    builder: (context, c) {
                      final cols = c.maxWidth >= 360 ? 2 : 1;
                      const gap = 12.0;
                      final itemW = (c.maxWidth - gap * (cols - 1)) / cols;
                      return Wrap(
                        spacing: gap,
                        runSpacing: 10,
                        children: [
                          for (final m in metrics)
                            SizedBox(
                              width: itemW,
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    m.$1,
                                    style: Theme.of(context)
                                        .textTheme
                                        .labelSmall
                                        ?.copyWith(color: cs.onSurfaceVariant),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    m.$2,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: Theme.of(context)
                                        .textTheme
                                        .bodySmall
                                        ?.copyWith(
                                          fontWeight: FontWeight.w500,
                                          fontFeatures: kTabularFigures,
                                        ),
                                  ),
                                ],
                              ),
                            ),
                        ],
                      );
                    },
                  ),
                  const SizedBox(height: 20),
                  Align(
                    alignment: Alignment.centerRight,
                    child: TextButton(
                      onPressed: onCancel,
                      child: const Text('Cancelar'),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
