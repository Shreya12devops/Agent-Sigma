import json
import yaml
import re
import argparse
import logging
from typing import List, Dict, Any

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class AgentSigmaEngine:
    def __init__(self, rules_path: str):
        self.rules = self.load_rules(rules_path)
        logger.info(f"Loaded {len(self.rules)} rules from {rules_path}")

    def load_rules(self, path: str) -> List[Dict[str, Any]]:
        with open(path, 'r') as f:
            data = yaml.safe_load(f)
            # Handle both single rule and list of rules
            return data if isinstance(data, list) else [data]

    def evaluate_condition(self, condition: Dict[str, Any], telemetry: Dict[str, Any]) -> bool:
        field = condition.get('field')
        operator = condition.get('operator')
        value = condition.get('value')

        # Get the field value from telemetry using dot notation
        telemetry_value = telemetry
        for key in field.split('.'):
            if isinstance(telemetry_value, dict):
                telemetry_value = telemetry_value.get(key)
            else:
                telemetry_value = None
                break

        if operator == 'equals':
            return telemetry_value == value
        elif operator == 'regex':
            return bool(re.search(value, str(telemetry_value)))
        elif operator == 'exists':
            return telemetry_value is not None
        return False

    def scan(self, telemetry_log: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        alerts = []
        for entry in telemetry_log:
            for rule in self.rules:
                conditions = rule.get('detection', {}).get('conditions', [])
                condition_type = rule.get('detection', {}).get('condition', 'all')

                if condition_type == 'all':
                    triggered = all(self.evaluate_condition(c, entry) for c in conditions)
                else:
                    triggered = any(self.evaluate_condition(c, entry) for c in conditions)

                if triggered:
                    alerts.append({
                        "rule_id": rule.get('id'),
                        "title": rule.get('title'),
                        "severity": rule.get('severity'),
                        "telemetry_entry": entry
                    })
        return alerts

def main():
    parser = argparse.ArgumentParser(description="Agent-Sigma Detection Engine")
    parser.add_argument("--rules", required=True, help="Path to YAML rules file")
    parser.add_argument("--log", required=True, help="Path to JSON telemetry log")
    args = parser.parse_args()

    engine = AgentSigmaEngine(args.rules)
    
    with open(args.log, 'r') as f:
        log_data = json.load(f)
        if not isinstance(log_data, list):
            log_data = [log_data]

    alerts = engine.scan(log_data)
    
    if alerts:
        logger.warning(f"Detected {len(alerts)} anomalies!")
        for alert in alerts:
            print(json.dumps(alert, indent=2))
    else:
        logger.info("No anomalies detected.")

if __name__ == "__main__":
    main()
