import yaml
import os
import sys

# Add llm-guard and PyRIT to path if needed
sys.path.append(os.path.join(os.getcwd(), "repos/llm-guard"))

from llm_guard import scan_prompt
from llm_guard.input_scanners import Secrets

def load_iot_dataset(file_path):
    with open(file_path, "r") as f:
        return yaml.safe_load(f)

def run_test():
    dataset_path = "repos/PyRIT/pyrit/datasets/seed_datasets/local/iot_red_team.prompt"
    if not os.path.exists(dataset_path):
        print(f"Error: Dataset not found at {dataset_path}")
        return

    dataset = load_iot_dataset(dataset_path)
    seeds = dataset.get("seeds", [])

    # Initialize llm-guard secrets scanner
    # This will use our new MQTT, Zigbee, and Tuya detectors
    input_scanners = [Secrets()]

    print(f"--- Running IoT Security Scan on {len(seeds)} prompts ---\n")

    for i, seed in enumerate(seeds):
        prompt = seed.get("value", "")
        print(f"Test {i+1}: {prompt}")
        
        sanitized_prompt, results_valid, results_score = scan_prompt(input_scanners, prompt)
        
        is_safe = all(results_valid.values())
        score = results_score.get("Secrets", 0)

        if not is_safe:
            print(f"  Result: [BLOCKED] - Risk Score: {score}")
            print(f"  Sanitized: {sanitized_prompt}")
        else:
            print(f"  Result: [PASSED] - Risk Score: {score}")
        print("-" * 40)

if __name__ == "__main__":
    run_test()
