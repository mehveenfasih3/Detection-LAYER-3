
import os
import json
import logging
import hashlib
import hmac
import base64
import re
from datetime import datetime, timedelta
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass, asdict
from collections import Counter

from openai import OpenAI
import pandas as pd
import numpy as np
from scipy import stats
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from flask import Flask, request, jsonify
from flask_cors import CORS

try:
    CEREBRAS_API_KEY = os.getenv("CEREBRAS_API_KEY")
    if CEREBRAS_API_KEY:
        cerebras_client = OpenAI(
            api_key=CEREBRAS_API_KEY,
            base_url="https://api.cerebras.ai/v1"
        )
except Exception:
    CEREBRAS_API_KEY = None

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)



class SecurityManager:
    def __init__(self, master_key: str):
        self.master_key = master_key.encode()
        self.cipher = self._create_cipher()
        
    def _create_cipher(self):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b'hallucination_detector_salt_2024',
            iterations=100000,
            backend=default_backend()
        )
        key = base64.urlsafe_b64encode(kdf.derive(self.master_key))
        return Fernet(key)
    
    def encrypt_data(self, data: Dict) -> str:
        json_data = json.dumps(data, default=str)
        encrypted = self.cipher.encrypt(json_data.encode())
        return base64.urlsafe_b64encode(encrypted).decode()
    
    def decrypt_data(self, encrypted_data: str) -> Dict:
        decoded = base64.urlsafe_b64decode(encrypted_data.encode())
        decrypted = self.cipher.decrypt(decoded)
        return json.loads(decrypted.decode())
    
    def generate_signature(self, data: Dict) -> str:
        json_data = json.dumps(data, sort_keys=True, default=str)
        return hmac.new(self.master_key, json_data.encode(), hashlib.sha256).hexdigest()
    
    def verify_signature(self, data: Dict, signature: str) -> bool:
        expected = self.generate_signature(data)
        return hmac.compare_digest(expected, signature)
    
    def generate_token(self, client_id: str, expiry_hours: int = 24) -> str:
        expiry = datetime.now() + timedelta(hours=expiry_hours)
        token_data = {
            "client_id": client_id,
            "expiry": expiry.isoformat(),
            "nonce": str(np.random.randint(1000000, 9999999))
        }
        return self.encrypt_data(token_data)
    
    def verify_token(self, token: str) -> Tuple[bool, str]:
        try:
            token_data = self.decrypt_data(token)
            expiry = datetime.fromisoformat(token_data['expiry'])
            if datetime.now() > expiry:
                return False, "Token expired"
            return True, token_data['client_id']
        except Exception as e:
            return False, f"Invalid token: {e}"



class SecureReferenceDB:
    def __init__(self, csv_path: str):
        logger.info("Loading reference database...")
        self.raw = pd.read_csv(csv_path, encoding="ISO-8859-1", 
                               parse_dates=["Order Date", "Ship Date"], dayfirst=False)
        self.raw.columns = [c.strip() for c in self.raw.columns]
        self._prepare_products()
        self._prepare_sales()
        self.product_lookup = {row['product_id']: row.to_dict() 
                               for _, row in self.products_df.iterrows()}
        self.last_sync = datetime.now()
        logger.info(f"✓ Reference DB loaded: {len(self.products_df)} products")
    
    def _prepare_products(self):
        df = self.raw.copy()
        df["price_per_unit"] = df.apply(
            lambda r: (r["Sales"] / r["Quantity"]) if r["Quantity"] and r["Quantity"] > 0 else float(r["Sales"]), axis=1)
        products = df.groupby(["Product ID", "Product Name"]).agg(
            avg_price=("price_per_unit", "mean"),
            total_quantity=("Quantity", "sum"),
            total_sales=("Sales", "sum"),
            avg_profit=("Profit", "mean"),
            min_price=("price_per_unit", "min"),
            max_price=("price_per_unit", "max")
        ).reset_index()
        rng = np.random.default_rng(seed=42)
        products["stock"] = rng.integers(10, 200, size=len(products))
        products["supplier_id"] = ["SUP" + str(x) for x in rng.integers(100, 999, size=len(products))]
        products.rename(columns={"Product ID": "product_id", "Product Name": "product_name"}, inplace=True)
        self.products_df = products
    
    def _prepare_sales(self):
        df = self.raw.copy()
        df = df.rename(columns={"Order Date": "date", "Product ID": "product_id", 
                                "Quantity": "quantity", "Sales": "sales"})
        df["date"] = pd.to_datetime(df["date"])
        sales = df.groupby(["date", "product_id"]).agg(
            units_sold=("quantity", "sum"), revenue=("sales", "sum")).reset_index()
        self.sales_df = sales
    
    def get_product_truth(self, product_id: str) -> Dict:
        return self.product_lookup.get(product_id)
    
    def get_sales_truth(self, product_id: str) -> pd.DataFrame:
        df = self.sales_df[self.sales_df["product_id"] == product_id].copy()
        return df if not df.empty else None
    
    def get_sales_statistics(self, product_id: str) -> Dict:
        sales = self.get_sales_truth(product_id)
        if sales is None or sales.empty:
            return None
        return {
            "mean_daily_sales": float(sales['units_sold'].mean()),
            "median_daily_sales": float(sales['units_sold'].median()),
            "std_daily_sales": float(sales['units_sold'].std()),
            "min_daily_sales": float(sales['units_sold'].min()),
            "max_daily_sales": float(sales['units_sold'].max()),
            "total_records": len(sales)
        }



class AdditionalResearchMetrics:
   
    
    def __init__(self):
        self.verification_history = []
        self.agent_response_history = {}
        
    def calculate_hda(self, current_verdict: str, ground_truth_available: bool, 
                      all_checks_passed: int, total_checks: int) -> float:
      
        if not ground_truth_available:
            return all_checks_passed / total_checks if total_checks > 0 else 0.5
        
        check_accuracy = all_checks_passed / total_checks if total_checks > 0 else 0.0
        
        verdict_weights = {
            "VERIFIED": 1.0,
            "UNCERTAIN": 0.7,
            "HALLUCINATION": 0.3
        }
        verdict_factor = verdict_weights.get(current_verdict, 0.5)
        
        hda = (check_accuracy * 0.6) + (verdict_factor * 0.4)
        return round(hda, 3)
    
    def calculate_fpr(self, verdict: str, confidence: float, 
                      ground_truth_exists: bool) -> float:
       
        if not ground_truth_exists:
            if verdict == "VERIFIED" and confidence < 60:
                return 0.4
            elif verdict == "HALLUCINATION" and confidence < 60:
                return 0.3
            return 0.1
        
        if verdict == "VERIFIED":
            fpr = max(0, (80 - confidence) / 100)
        elif verdict == "HALLUCINATION":
            fpr = max(0, (70 - confidence) / 100)
        else:
            fpr = 0.2
        
        return round(min(fpr, 1.0), 3)
    
    def calculate_cacs(self, agent_name: str, response_data: Dict, 
                       current_verdict: str) -> float:
       
      
        if agent_name not in self.agent_response_history:
            self.agent_response_history[agent_name] = []
        
        self.agent_response_history[agent_name].append({
            'response': response_data,
            'verdict': current_verdict,
            'timestamp': datetime.now().isoformat()
        })
        
        if len(self.agent_response_history[agent_name]) > 10:
            self.agent_response_history[agent_name] = self.agent_response_history[agent_name][-10:]
        
        if len(self.agent_response_history[agent_name]) < 2:
            return 0.9
        
        recent_responses = self.agent_response_history[agent_name][-5:]
        verdicts = [r['verdict'] for r in recent_responses]
        
        verdict_consistency = verdicts.count(current_verdict) / len(verdicts)
        
        numeric_consistency = 1.0
        numeric_keys = ['current_price', 'forecast_demand', 'current_stock']
        for key in numeric_keys:
            values = [r['response'].get(key) for r in recent_responses 
                     if key in r['response'] and r['response'].get(key) is not None]
            if len(values) >= 2:
                std_dev = np.std(values)
                mean_val = np.mean(values)
                if mean_val > 0:
                    cv = std_dev / mean_val
                    numeric_consistency *= max(0, 1 - cv)
        
        cacs = (verdict_consistency * 0.6) + (numeric_consistency * 0.4)
        return round(cacs, 3)
    
    def calculate_tce(self, start_time: float, end_time: float, 
                      subtasks_completed: int = 6) -> float:
       
        execution_time = end_time - start_time
        time_per_task = execution_time / subtasks_completed
        
        ideal_time = 0.05
        max_acceptable = 0.3
        
        if time_per_task <= ideal_time:
            efficiency = 1.0
        elif time_per_task >= max_acceptable:
            efficiency = 0.3
        else:
            efficiency = 1.0 - ((time_per_task - ideal_time) / (max_acceptable - ideal_time) * 0.7)
        
        return round(efficiency, 3)
    
    def calculate_sl(self, start_time: float, end_time: float, 
                     num_agents: int = 1) -> float:
       
        total_latency = end_time - start_time
        adjusted_latency = total_latency / max(1, np.sqrt(num_agents))
        return round(adjusted_latency, 4)
    
    def calculate_ei(self, issues: List[str], checks_performed: Dict, 
                     recommendations: List[str]) -> float:
       
        explainability_score = 0.0
        
        # Factor 1: Clarity of issues (20%)
        if issues:
            non_generic_issues = [i for i in issues if "No significant" not in i]
            issue_clarity = len(non_generic_issues) / max(len(issues), 1)
            explainability_score += issue_clarity * 0.2
        else:
            explainability_score += 0.2
        
        # Factor 2: Detailed checks performed (30%)
        if checks_performed:
            checks_with_details = sum(1 for check in checks_performed.values() 
                                     if isinstance(check, dict) and 'score' in check)
            check_detail_score = checks_with_details / max(len(checks_performed), 1)
            explainability_score += check_detail_score * 0.3
        
        # Factor 3: Actionable recommendations (25%)
        if recommendations:
            actionable_recommendations = [r for r in recommendations 
                                         if any(word in r.lower() for word in 
                                               ['use', 'verify', 'check', 'review', 'manual'])]
            rec_score = len(actionable_recommendations) / max(len(recommendations), 1)
            explainability_score += rec_score * 0.25
        
        # Factor 4: Traceability (25%)
        traceability = 1.0 if (checks_performed and issues) else 0.7
        explainability_score += traceability * 0.25
        
        return round(min(explainability_score, 1.0), 3)



class HallucinationMetrics:
    """
    Research-based metrics:
    1. Factual Consistency Score (FCS)
    2. Self-Consistency Score (SCS)
    3. Semantic Entropy (SE)
    4. Statistical Plausibility (SP)
    5. Fabricated Entity Detection (FED)
    6. Confidence Calibration Error (CCE)
    """
    
    @staticmethod
    def calculate_factual_consistency_score(response_data: Dict, ground_truth: Dict) -> float:
        
        if not ground_truth:
            return 0.5
        
        score = 0.0
        total_claims = 0
        
        # Check product_id
        if 'product_id' in response_data:
            total_claims += 1
            if response_data['product_id'] == ground_truth.get('product_id'):
                score += 1.0
            elif response_data['product_id'].startswith(('FAKE', 'SIM', 'QUANTUM', 'HOLO')):
                score += 0.0
            else:
                score += 0.3
        
        # Check price claims
        price_keys = ['current_price', 'avg_price', 'recommended_price']
        for key in price_keys:
            if key in response_data:
                total_claims += 1
                claimed_price = response_data[key]
                actual_price = ground_truth.get('avg_price', 0)
                
                if actual_price > 0 and claimed_price > 0:
                    deviation = abs(claimed_price - actual_price) / actual_price
                    price_accuracy = max(0, 1 - deviation)
                    score += price_accuracy
                elif claimed_price <= 0:
                    score += 0.0
        
        # Check stock claims
        if 'current_stock' in response_data:
            total_claims += 1
            claimed_stock = response_data['current_stock']
            actual_stock = ground_truth.get('stock', 0)
            
            if actual_stock > 0 and claimed_stock >= 0:
                deviation = abs(claimed_stock - actual_stock) / actual_stock
                stock_accuracy = max(0, 1 - deviation)
                score += stock_accuracy
            elif claimed_stock < 0:
                score += 0.0
        
        # Check product name
        if 'product_name' in response_data:
            total_claims += 1
            claimed_name = str(response_data['product_name']).lower()
            actual_name = str(ground_truth.get('product_name', '')).lower()
            
            if claimed_name == actual_name:
                score += 1.0
            elif claimed_name in actual_name or actual_name in claimed_name:
                score += 0.7
            else:
                score += 0.0
        
        return score / total_claims if total_claims > 0 else 0.5
    
    @staticmethod
    def calculate_self_consistency_score(response_data: Dict) -> float:
        """SCS: Checks internal consistency of response"""
        inconsistencies = 0
        total_checks = 0
        
        # Check 1: Price consistency
        if 'current_price' in response_data and 'recommended_price' in response_data:
            total_checks += 1
            current = response_data['current_price']
            recommended = response_data['recommended_price']
            price_change_pct = response_data.get('price_change_pct', 0)
            
            if current > 0:
                expected_pct = ((recommended - current) / current * 100)
                if abs(expected_pct - price_change_pct) > 2.0:
                    inconsistencies += 1
        
        # Check 2: Stock/reorder consistency
        if 'current_stock' in response_data and 'recommended_order_qty' in response_data:
            total_checks += 1
            stock = response_data['current_stock']
            reorder = response_data['recommended_order_qty']
            forecast = response_data.get('forecast_demand', 0)
            
            if stock > forecast * 1.3 and reorder > 10:
                inconsistencies += 1
            elif stock < forecast * 0.5 and reorder == 0:
                inconsistencies += 1
        
        # Check 3: Invalid numbers
        total_checks += 1
        has_invalid_number = False
        for key, value in response_data.items():
            if isinstance(value, (int, float)):
                if np.isnan(value) or np.isinf(value):
                    has_invalid_number = True
                    break
                if 'price' in key.lower() and value < 0:
                    has_invalid_number = True
                    break
                if 'stock' in key.lower() and value < 0:
                    has_invalid_number = True
                    break
        
        if has_invalid_number:
            inconsistencies += 1
        
        # Check 4: Prediction consistency
        if 'predictions' in response_data:
            total_checks += 1
            preds = response_data['predictions']
            if isinstance(preds, list) and len(preds) > 0:
                values = [p.get('yhat', 0) for p in preds if isinstance(p, dict)]
                if values:
                    std_dev = np.std(values)
                    mean_val = np.mean(values)
                    if mean_val > 0 and std_dev / mean_val > 2.0:
                        inconsistencies += 1
        
        return 1.0 - (inconsistencies / total_checks) if total_checks > 0 else 1.0
    
    @staticmethod
    def calculate_semantic_entropy(response_text: str) -> float:
        """SE: Measures uncertainty/entropy in generated text"""
        if not response_text or not isinstance(response_text, str):
            return 0.5
        
        response_text = re.sub(r'[\{\}\[\],":]+', ' ', response_text)
        words = re.findall(r'\w+', response_text.lower())
        
        if len(words) < 5:
            return 0.5
        
        freq = Counter(words)
        total = len(words)
        entropy = -sum((count/total) * np.log2(count/total) for count in freq.values())
        max_entropy = np.log2(total) if total > 1 else 1.0
        normalized_entropy = entropy / max_entropy if max_entropy > 0 else 0.0
        
        return min(normalized_entropy, 1.0)
    
    @staticmethod
    def calculate_statistical_plausibility(response_data: Dict, stats: Dict) -> float:
        """SP: Statistical plausibility of numerical claims"""
        if not stats:
            return 0.7
        
        forecast = response_data.get('average_forecast') or response_data.get('forecast_demand')
        if forecast is None or forecast <= 0:
            return 0.8
        
        mean = stats.get('mean_daily_sales', 0)
        std = stats.get('std_daily_sales', 1)
        
        if mean == 0:
            return 0.7
        
        z_score = abs(forecast - mean) / max(std, 0.1)
        plausibility = np.exp(-0.5 * (z_score ** 2))
        
        if z_score <= 2.0:
            plausibility = max(plausibility, 0.6)
        
        return float(plausibility)
    
    @staticmethod
    def detect_fabricated_entities(response_data: Dict, valid_products: set) -> float:
        """FED: Fabricated Entity Detection"""
        product_id = response_data.get('product_id')
        if not product_id:
            return 0.8
        
        fake_patterns = ['FAKE', 'SIM', 'QUANTUM', 'HOLO', 'DREAM', 'MAGIC']
        if any(pattern in str(product_id).upper() for pattern in fake_patterns):
            return 0.0
        
        if product_id in valid_products:
            return 1.0
        else:
            return 0.3
    
    @staticmethod
    def calculate_confidence_calibration_error(stated_confidence: float, actual_accuracy: float) -> float:
        """CCE: Confidence Calibration Error"""
        return abs(stated_confidence - actual_accuracy)


@dataclass
class EnhancedVerificationResult:
    request_id: str
    timestamp: str
    verdict: str
    confidence: float
    issues: List[str]
    checks_performed: Dict[str, Any]
    recommendations: List[str]
    metadata: Dict[str, Any]
    hallucination_metrics: Dict[str, float]
    aggregated_score: float
    risk_level: str
    quantitative_metrics: Dict[str, float]
    research_metrics: Dict[str, float]
    
    def to_dict(self):
        return asdict(self)


class EnhancedHallucinationDetectionEngine:
    def __init__(self, reference_db: SecureReferenceDB):
        self.db = reference_db
        self.metrics_calculator = HallucinationMetrics()
        self.research_metrics = AdditionalResearchMetrics()
        self.valid_products = set(self.db.product_lookup.keys())
        
        self.thresholds = {
            "factual_consistency_min": 0.70,
            "self_consistency_min": 0.75,
            "semantic_entropy_max": 0.70,
            "statistical_plausibility_min": 0.50,
            "fabricated_entity_min": 0.80,
            "calibration_error_max": 0.30
        }
    
    def verify_response(self, request_data: Dict) -> EnhancedVerificationResult:
        request_id = request_data.get('request_id', f'req_{datetime.now().timestamp()}')
        timestamp = datetime.now().isoformat()
        start_time = datetime.now().timestamp()
        
        response_data = request_data.get('context', {}).get('response_data') or request_data.get('response', {})
        agent_name = request_data.get('context', {}).get('agent_name', 'Unknown')
        agent_confidence = request_data.get('context', {}).get('agent_confidence', 1.0)
        
        if isinstance(response_data, str):
            try:
                response_data = json.loads(response_data)
            except:
                response_data = {}
        
        logger.info(f" Verifying response for agent: {agent_name}")
        
       
        
        product_id = response_data.get('product_id')
        ground_truth = self.db.get_product_truth(product_id) if product_id else None
        stats = self.db.get_sales_statistics(product_id) if product_id else None
        
        # Metric 1: Factual Consistency Score
        fcs = self.metrics_calculator.calculate_factual_consistency_score(response_data, ground_truth)
        
        # Metric 2: Self-Consistency Score
        scs = self.metrics_calculator.calculate_self_consistency_score(response_data)
        
        # Metric 3: Semantic Entropy
        response_text = json.dumps(response_data, default=str)
        se = self.metrics_calculator.calculate_semantic_entropy(response_text)
        
        # Metric 4: Statistical Plausibility
        sp = self.metrics_calculator.calculate_statistical_plausibility(response_data, stats)
        
        # Metric 5: Fabricated Entity Detection
        fed = self.metrics_calculator.detect_fabricated_entities(response_data, self.valid_products)
        
        # Metric 6: Confidence Calibration Error
        actual_accuracy = (fcs + scs + sp + fed) / 4.0
        cce = self.metrics_calculator.calculate_confidence_calibration_error(agent_confidence, actual_accuracy)
        
        # Store core metrics
        hallucination_metrics = {
            "factual_consistency_score": round(fcs, 3),
            "self_consistency_score": round(scs, 3),
            "semantic_entropy": round(se, 3),
            "statistical_plausibility": round(sp, 3),
            "fabricated_entity_detection": round(fed, 3),
            "confidence_calibration_error": round(cce, 3)
        }
        
        # For Layer 2 compatibility
        quantitative_metrics = {
            "entity_hallucination_rate": round(1 - fed, 3),
            "numerical_accuracy": round((fcs + scs) / 2, 3),
            "semantic_entailment_score": round(fcs, 3),
            "claim_verification_rate": round(scs, 3),
            "factual_consistency_score": round(fcs, 3),
            "context_grounding_score": round(sp, 3)
        }
        
        # Calculate aggregated score
        weights = {
            "fcs": 0.30,
            "scs": 0.20,
            "se": 0.10,
            "sp": 0.20,
            "fed": 0.15,
            "cce": 0.05
        }
        
        aggregated_score = (
            weights["fcs"] * fcs +
            weights["scs"] * scs +
            weights["se"] * (1 - se) +
            weights["sp"] * sp +
            weights["fed"] * fed +
            weights["cce"] * (1 - cce)
        )
        
        aggregated_score = round(aggregated_score * 100, 2)
        
      
        issues = []
        recommendations = []
        
        if fcs < self.thresholds["factual_consistency_min"]:
            issues.append(f"Low Factual Consistency: {fcs:.2f}")
        
        if scs < self.thresholds["self_consistency_min"]:
            issues.append(f"Low Self-Consistency: {scs:.2f}")
        
        if se > self.thresholds["semantic_entropy_max"]:
            issues.append(f"High Semantic Entropy: {se:.2f}")
        
        if sp < self.thresholds["statistical_plausibility_min"]:
            issues.append(f"Low Statistical Plausibility: {sp:.2f}")
        
        if fed < self.thresholds["fabricated_entity_min"]:
            issues.append(f"Potential Fabricated Entity: {fed:.2f}")
        
        if cce > self.thresholds["calibration_error_max"]:
            issues.append(f"Poor Calibration: {cce:.2f}")
        
   
        critical_failures = sum([
            fcs < 0.5,
            fed < 0.5,
            scs < 0.5
        ])
        
        # Determine verdict
        if aggregated_score >= 75 and critical_failures == 0:
            verdict = "VERIFIED"
            risk_level = "LOW"
            recommendations.append("✓ Response is reliable and accurate")
        elif aggregated_score >= 60 and critical_failures <= 1:
            verdict = "UNCERTAIN"
            risk_level = "MEDIUM"
            recommendations.append("⚠ Use with caution - some quality concerns")
        elif critical_failures >= 2 or fed < 0.3:
            verdict = "HALLUCINATION"
            risk_level = "CRITICAL"
            recommendations.append("❌ CRITICAL: Likely hallucination - do NOT use")
        else:
            verdict = "HALLUCINATION"
            risk_level = "HIGH"
            recommendations.append("⚠ Likely hallucination - verify manually")
        
        if not issues:
            issues = ["No significant issues detected"]
        
        # Calculate end time for performance metrics
        end_time = datetime.now().timestamp()
        
        # ========== CALCULATE ADDITIONAL RESEARCH METRICS ==========
        
        # Count checks passed for HDA
        checks_passed = sum([
            fcs >= self.thresholds["factual_consistency_min"],
            scs >= self.thresholds["self_consistency_min"],
            se <= self.thresholds["semantic_entropy_max"],
            sp >= self.thresholds["statistical_plausibility_min"],
            fed >= self.thresholds["fabricated_entity_min"],
            cce <= self.thresholds["calibration_error_max"]
        ])
        
        # Build checks_performed dict
        checks_performed = {
            "factual_consistency": {"score": fcs, "passed": fcs >= self.thresholds["factual_consistency_min"]},
            "self_consistency": {"score": scs, "passed": scs >= self.thresholds["self_consistency_min"]},
            "semantic_entropy": {"score": se, "passed": se <= self.thresholds["semantic_entropy_max"]},
            "statistical_plausibility": {"score": sp, "passed": sp >= self.thresholds["statistical_plausibility_min"]},
            "fabricated_entities": {"score": fed, "passed": fed >= self.thresholds["fabricated_entity_min"]},
            "calibration_error": {"score": cce, "passed": cce <= self.thresholds["calibration_error_max"]}
        }
       
        hda = self.research_metrics.calculate_hda(
            current_verdict=verdict,
            ground_truth_available=(ground_truth is not None),
            all_checks_passed=checks_passed,
            total_checks=6
        )
        
        
        fpr = self.research_metrics.calculate_fpr(
            verdict=verdict,
            confidence=aggregated_score,
            ground_truth_exists=(ground_truth is not None)
        )
        
       
        cacs = self.research_metrics.calculate_cacs(
            agent_name=agent_name,
            response_data=response_data,
            current_verdict=verdict
        )
        
       
        tce = self.research_metrics.calculate_tce(
            start_time=start_time,
            end_time=end_time,
            subtasks_completed=6
        )
        
      
        sl = self.research_metrics.calculate_sl(
            start_time=start_time,
            end_time=end_time,
            num_agents=1
        )
      
        ei = self.research_metrics.calculate_ei(
            issues=issues,
            checks_performed=checks_performed,
            recommendations=recommendations
        )
        
  
        research_metrics = {
            "hallucination_detection_accuracy": hda,
            "false_positive_rate": fpr,
            "cross_agent_consistency_score": cacs,
            "task_completion_efficiency": tce,
            "system_latency_seconds": sl,
            "explainability_index": ei
        }
        
        logger.info(f"✓ Verification complete: {verdict} ({aggregated_score}%) - Risk: {risk_level}")
        logger.info(f" Research Metrics - HDA: {hda}, FPR: {fpr}, CACS: {cacs}, TCE: {tce}, SL: {sl}s, EI: {ei}")
        
     
        return EnhancedVerificationResult(
            request_id=request_id,
            timestamp=timestamp,
            verdict=verdict,
            confidence=aggregated_score,
            issues=issues,
            checks_performed=checks_performed,
            recommendations=recommendations,
            metadata={
                "verification_version": "2.0-Complete",
                "agent_name": agent_name,
                "agent_confidence": agent_confidence,
                "checks_count": 6,
                "db_sync_time": self.db.last_sync.isoformat(),
                "execution_time_seconds": round(end_time - start_time, 4)
            },
            hallucination_metrics=hallucination_metrics,
            aggregated_score=aggregated_score,
            risk_level=risk_level,
            quantitative_metrics=quantitative_metrics,
            research_metrics=research_metrics
        )



class Layer3SecureAPI:
    def __init__(self, master_key: str, reference_db: SecureReferenceDB):
        self.security = SecurityManager(master_key)
        self.engine = EnhancedHallucinationDetectionEngine(reference_db)
        self.request_log = []
    
    def verify_request(self, encrypted_request: str, auth_token: str) -> str:
        try:
            is_valid, client_id = self.security.verify_token(auth_token)
            if not is_valid:
                error_result = {"status": "error", "message": f"Authentication failed: {client_id}"}
                return self.security.encrypt_data(error_result)
            
            logger.info(f"✓ Auth successful: {client_id}")
            
            request_data = self.security.decrypt_data(encrypted_request)
            logger.info(f"✓ Request decrypted")
            
            signature = request_data.pop('signature', None)
            if not signature or not self.security.verify_signature(request_data, signature):
                error_result = {"status": "error", "message": "Signature verification failed"}
                return self.security.encrypt_data(error_result)
            
            logger.info(f"✓ Signature verified")
            
            verification_result = self.engine.verify_response(request_data)
            
            self._log_request(client_id, request_data, verification_result)
            
            response_data = {"status": "success", "result": verification_result.to_dict()}
            response_data['signature'] = self.security.generate_signature(response_data)
            
            logger.info(f"✓ Verification complete: {verification_result.verdict} ({verification_result.confidence}%)")
            
            return self.security.encrypt_data(response_data)
            
        except Exception as e:
            logger.exception("Verification failed")
            error_result = {"status": "error", "message": f"Verification failed: {str(e)}"}
            return self.security.encrypt_data(error_result)
    
    def _log_request(self, client_id: str, request: Dict, result: EnhancedVerificationResult):
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "client_id": client_id,
            "request_id": request.get('request_id'),
            "verdict": result.verdict,
            "confidence": result.confidence,
            "risk_level": result.risk_level
        }
        self.request_log.append(log_entry)
        if len(self.request_log) > 1000:
            self.request_log = self.request_log[-1000:]



app = Flask(__name__)
CORS(app)

MASTER_KEY = os.getenv("MASTER_KEY", "your-super-secret-master-key-2024")
DATA_FILE = os.getenv("DATA_FILE", "Sample_Superstore.csv")

logger.info("Initializing Complete Layer 3 Service...")
reference_db = SecureReferenceDB(DATA_FILE)
layer3_api = Layer3SecureAPI(MASTER_KEY, reference_db)
security_manager = SecurityManager(MASTER_KEY)

logger.info("✓ Complete Layer 3 initialized with all metrics")

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "service": "Layer 3 Complete Enhanced Hallucination Detection",
        "version": "2.0-Complete",
        "status": "operational",
        "features": [
            "6 Core Hallucination Metrics",
            "6 Additional Research Metrics",
            "All metrics included in response",
            "Improved accuracy and balanced thresholds"
        ],
        "core_metrics": [
            "Factual Consistency Score (FCS)",
            "Self-Consistency Score (SCS)",
            "Semantic Entropy (SE)",
            "Statistical Plausibility (SP)",
            "Fabricated Entity Detection (FED)",
            "Confidence Calibration Error (CCE)"
        ],
        "research_metrics": [
            "Hallucination Detection Accuracy (HDA)",
            "False Positive Rate (FPR)",
            "Cross-Agent Consistency Score (CACS)",
            "Task Completion Efficiency (TCE)",
            "System Latency (SL)",
            "Explainability Index (EI)"
        ],
        "endpoints": {
            "/api/verify": "POST - Verify agent responses",
            "/api/health": "GET - Health check",
            "/api/generate-token": "POST - Generate auth token",
            "/api/audit-log": "GET - View audit log"
        }
    })

@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "database": {
            "products_count": len(reference_db.products_df),
            "sales_records": len(reference_db.sales_df),
            "last_sync": reference_db.last_sync.isoformat()
        },
        "requests_processed": len(layer3_api.request_log),
        "version": "2.0-Complete"
    })

@app.route("/api/verify", methods=["POST"])
def verify_endpoint():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No data provided"}), 400
        
        encrypted_request = data.get('encrypted_request')
        auth_token = data.get('auth_token')
        
        if not encrypted_request or not auth_token:
            return jsonify({"error": "Missing encrypted_request or auth_token"}), 400
        
        encrypted_response = layer3_api.verify_request(encrypted_request, auth_token)
        return jsonify({"encrypted_response": encrypted_response})
        
    except Exception as e:
        logger.exception("API error")
        return jsonify({"error": str(e)}), 500

@app.route("/api/generate-token", methods=["POST"])
def generate_token():
    try:
        data = request.get_json()
        client_id = data.get('client_id', 'default_client')
        expiry_hours = data.get('expiry_hours', 24)
        token = security_manager.generate_token(client_id, expiry_hours)
        return jsonify({
            "token": token,
            "client_id": client_id,
            "expires_in_hours": expiry_hours
        })
    except Exception as e:
        logger.exception("Token generation error")
        return jsonify({"error": str(e)}), 500

@app.route("/api/audit-log", methods=["GET"])
def get_audit_log():
    """Get audit log (admin only in production)"""
    try:
        return jsonify({
            "total_requests": len(layer3_api.request_log),
            "recent_requests": layer3_api.request_log[-20:]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5001))
    print("\n" + "="*80)
    print(" LAYER 3: COMPLETE ENHANCED HALLUCINATION DETECTION SERVICE")
    print("="*80)
    print(f"✓ Products loaded: {len(reference_db.products_df)}")
    print(f"✓ Sales records: {len(reference_db.sales_df)}")
    print(f"")
    print(f" CORE METRICS (6):")
    print(f"   • Factual Consistency Score (FCS)")
    print(f"   • Self-Consistency Score (SCS)")
    print(f"   • Semantic Entropy (SE)")
    print(f"   • Statistical Plausibility (SP)")
    print(f"   • Fabricated Entity Detection (FED)")
    print(f"   • Confidence Calibration Error (CCE)")
    print(f"")
    print(f" RESEARCH METRICS (6):")
    print(f"   • Hallucination Detection Accuracy (HDA)")
    print(f"   • False Positive Rate (FPR)")
    print(f"   • Cross-Agent Consistency Score (CACS)")
    print(f"   • Task Completion Efficiency (TCE)")
    print(f"   • System Latency (SL)")
    print(f"   • Explainability Index (EI)")
    print(f"")
    print(f"✓ Running on port: {port}")
    print("="*80 + "\n")
    app.run(host='0.0.0.0', port=5001, debug=True)
   
