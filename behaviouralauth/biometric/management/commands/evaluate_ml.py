from django.conf import settings
from django.core.management.base import BaseCommand

from biometric.evaluate_models import run_evaluation


class Command(BaseCommand):
    help = "Evaluate Isolation Forest vs One-Class SVM (synthetic demo or real multi-session CSV)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--csv",
            type=str,
            default=None,
            help="Path to real multi-session CSV (columns: user_id, session_id, + 16 feature columns).",
        )

    def handle(self, *args, **options):
        summary = run_evaluation(settings.ML_ARTIFACTS_DIR, csv_path=options["csv"])
        self.stdout.write(self.style.SUCCESS(f"Evaluation artifacts written to {settings.ML_ARTIFACTS_DIR}"))
        self.stdout.write(f"Source: {summary['dataset']['source']}")
        for name, m in summary["models"].items():
            self.stdout.write(
                f"  {name}: FAR={m['far']:.4f} FRR={m['frr']:.4f} EER={m['eer']:.4f} "
                f"F1={m['f1']:.4f} AUC={m['roc_auc']:.4f}"
            )
