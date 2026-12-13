"""Воспроизводимое сравнение исходной и доработанной моделей."""

import argparse
import math
import random
import statistics
from pathlib import Path

if __package__:
    from .assessment import assess, read_model, read_profile
    from .criteria import CATALOG
    from .legacy_assessor import SystemSecurityAssessor
    from .reporting import json_text
else:
    from assessment import assess, read_model, read_profile
    from criteria import CATALOG
    from legacy_assessor import SystemSecurityAssessor
    from reporting import json_text


ROOT = Path(__file__).resolve().parent
SCENARIOS = ("initial", "partial", "advanced", "unbalanced")
KEYS = tuple((domain, criterion.key) for domain, items in CATALOG.items() for criterion in items)
# Порядок соответствует KEYS. В исходной модели выбран продукт Suricata.
LEGACY_WEIGHTS = (3, 2, 2, 1, 2, 1, 3, 2, 3, 2, 1, 2, 3, 3, 2, 2, 1, 1)
SEED = 4215
TRIALS = 5000


def binary_levels(levels):
    # Набор источников в исходном коде проверяется на полноту, остальные признаки — по порогу.
    return [
        int(level >= (4 if key == "data_sources" else 3))
        for (_, key), level in zip(KEYS, levels)
    ]


def legacy_assessment(levels):
    config = {domain: {} for domain in CATALOG}
    for (domain, key), binary in zip(KEYS, binary_levels(levels)):
        config[domain][key] = bool(binary)
    config["ids"]["product"] = "Suricata"
    config["ids"]["inline_mode"] = config["ids"].pop("deployment_mode")
    sources = ("firewall", "endpoint", "ids", "os")
    config["siem"]["data_sources"] = sources[:levels[KEYS.index(("siem", "data_sources"))]]
    return SystemSecurityAssessor(config).evaluate()["overall_percent"]


def score(levels, weights):
    return 100 * math.fsum(level * weight for level, weight in zip(levels, weights)) / math.fsum(weights)


def variants(levels, old_weights, new_weights):
    levels_normalized = [level / 4 for level in levels]
    return (
        score(binary_levels(levels), old_weights),
        score(levels_normalized, old_weights),
        score(levels_normalized, new_weights),
    )


def run_experiment():
    diagnostics, fingerprint = read_model()
    rng = random.Random(SEED)
    summary = {}
    models = ("legacy", "linear_with_legacy_weights", "ahp")
    for scenario in SCENARIOS:
        profile = read_profile(ROOT / "examples" / f"{scenario}.json")
        levels = [profile["maturity"][domain][key] for domain, key in KEYS]
        result = assess(profile, diagnostics, fingerprint)
        new_weights = [result["components"][domain]["criteria"][key]["global_weight"] for domain, key in KEYS]
        nominal = variants(levels, LEGACY_WEIGHTS, new_weights)
        if round(nominal[0], 2) != legacy_assessment(levels) or not math.isclose(nominal[2], result["overall_score"]):
            raise RuntimeError(f"Формула эксперимента расходится с программой для сценария {scenario}.")
        samples = {
            "weights_only": [], "levels_only": [], "both": [],
        }
        for _ in range(TRIALS):
            # Используем одни возмущения для всех моделей, чтобы сравнить их на одинаковых входах.
            factors = [rng.uniform(0.8, 1.2) for _ in KEYS]
            old_varied = [w * f for w, f in zip(LEGACY_WEIGHTS, factors)]
            new_varied = [w * f for w, f in zip(new_weights, factors)]
            jitter = rng.choices((-1, 0, 1), weights=(15, 70, 15), k=len(KEYS))
            noisy_levels = [max(0, min(4, level + delta)) for level, delta in zip(levels, jitter)]
            samples["weights_only"].append(variants(levels, old_varied, new_varied))
            samples["levels_only"].append(variants(noisy_levels, LEGACY_WEIGHTS, new_weights))
            samples["both"].append(variants(noisy_levels, old_varied, new_varied))
        summary[scenario] = {
            "nominal": dict(zip(models, nominal)),
            "std_dev": {
                condition: dict(zip(models, (statistics.pstdev(values) for values in zip(*trials))))
                for condition, trials in samples.items()
            },
        }
    return {
        "seed": SEED, "trials_per_scenario": TRIALS, "model_id": fingerprint,
        "weight_factor_interval": [0.8, 1.2],
        "maturity_shift_probabilities": {"-1": 0.15, "0": 0.70, "1": 0.15},
        "scenarios": summary,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="файл для результатов JSON (по умолчанию stdout)")
    args = parser.parse_args()
    data = json_text(run_experiment())
    if args.output is None:
        print(data, end="")
    else:
        args.output.write_text(data, encoding="utf-8")


if __name__ == "__main__":
    main()
