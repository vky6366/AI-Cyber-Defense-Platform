import json
import requests
from pyspark.sql import SparkSession
from feature_engineering import extract_features
from anomaly_detection import detect_anomalies

FASTAPI_URL = "http://localhost:8000/analyze"

def run_pipeline():
    print("🚀 Initializing PySpark Session...")
    spark = SparkSession.builder \
        .appName("CyberDefensePipeline") \
        .master("local[*]") \
        .getOrCreate()
        
    spark.sparkContext.setLogLevel("ERROR")
        
    print("📖 Reading Raw Logs...")
    # Read massive JSON files
    raw_df = spark.read.json("data/raw_logs/*.json")
    print(f"Total raw events ingested: {raw_df.count()}")
    
    print("⚙️ Running Feature Engineering & Sessionization...")
    features_df = extract_features(raw_df)
    features_df.cache() # Cache since we use it multiple times
    print(f"Total Unique IP Sessions: {features_df.count()}")
    
    print("🧠 Running MLlib Anomaly Detection (KMeans)...")
    anomalous_df = detect_anomalies(features_df)
    
    num_anomalies = anomalous_df.count()
    print(f"🚨 Found {num_anomalies} Highly Suspicious Sessions!")
    
    if num_anomalies == 0:
        print("✅ No threats detected. Exiting.")
        spark.stop()
        return
        
    print("📤 Forwarding Anomalous Sessions to FastAPI LangGraph Backend...")
    
    # Extract the raw logs for the anomalous sessions and send to LangGraph
    # We collect them to the driver node since the number of anomalies is small.
    # In production with thousands of anomalies, we would use foreachPartition to send parallel requests.
    results = anomalous_df.select("ip", "risk_score", "raw_logs").collect()
    
    for row in results:
        ip = row["ip"]
        risk_score = row["risk_score"]
        raw_logs = row["raw_logs"]
        
        print(f"--> Sending Session for IP {ip} (Risk Score: {risk_score:.1f}) to LangGraph...")
        
        # Convert row object dicts back to standard python dicts to serialize to JSON
        payload = [log.asDict() for log in raw_logs]
        
        try:
            response = requests.post(FASTAPI_URL, json=payload, timeout=10)
            if response.status_code == 200:
                print(f"    ✅ Successfully queued Incident for IP {ip}!")
            else:
                print(f"    ❌ Failed to queue Incident. Status Code: {response.status_code}")
        except Exception as e:
            print(f"    ❌ Connection Error: {e}. Is FastAPI running?")
            
    print("🏁 Pipeline Complete.")
    spark.stop()

if __name__ == "__main__":
    run_pipeline()
