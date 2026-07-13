from pyspark.sql import DataFrame
import pyspark.sql.functions as F
from pyspark.sql.types import FloatType
from pyspark.ml.feature import VectorAssembler, StandardScaler
from pyspark.ml.clustering import KMeans
import numpy as np

def detect_anomalies(features_df: DataFrame) -> DataFrame:
    """
    Uses PySpark MLlib (KMeans) to cluster normal behavior and identify statistical outliers.
    """
    
    # Define the features to use for clustering
    feature_cols = [
        "failed_login_count",
        "successful_login_count",
        "total_bytes_transferred",
        "command_count",
        "session_duration_seconds"
    ]
    
    # 1. Assemble features into a single vector
    assembler = VectorAssembler(inputCols=feature_cols, outputCol="raw_features")
    vector_df = assembler.transform(features_df)
    
    # 2. Scale features so large numbers (like bytes) don't dominate small numbers (like failed logins)
    scaler = StandardScaler(inputCol="raw_features", outputCol="features", withStd=True, withMean=True)
    scaler_model = scaler.fit(vector_df)
    scaled_df = scaler_model.transform(vector_df)
    
    # 3. Train KMeans clustering
    # Assuming k=3 typical behaviors in our network (e.g. users, servers, automated health checks)
    kmeans = KMeans().setK(3).setSeed(1).setFeaturesCol("features")
    model = kmeans.fit(scaled_df)
    
    # Assign each session to a cluster
    predictions = model.transform(scaled_df)
    
    # Get cluster centers
    centers = model.clusterCenters()
    
    # 4. Calculate Distance from Cluster Center (Anomaly Score)
    # The farther a session is from its assigned cluster, the more anomalous it is.
    def calculate_distance(features_vec, prediction):
        center = centers[prediction]
        # Euclidean distance
        dist = float(np.linalg.norm(features_vec.toArray() - center))
        return dist

    distance_udf = F.udf(calculate_distance, FloatType())
    
    scored_df = predictions.withColumn("anomaly_score", distance_udf(F.col("features"), F.col("prediction")))
    
    # 5. Filter for Outliers (Risk Scoring)
    # Calculate the mean and stddev of anomaly scores across all data
    stats = scored_df.select(F.mean("anomaly_score").alias("mean"), F.stddev("anomaly_score").alias("stddev")).collect()[0]
    mean_dist = stats["mean"]
    stddev_dist = stats["stddev"]
    
    # If stddev is None (e.g., very little data), default to a small value
    if stddev_dist is None:
        stddev_dist = 1.0
        
    threshold = mean_dist + (2 * stddev_dist) # Anything 2 standard deviations away is highly anomalous
    
    # Add a final risk score out of 100
    final_df = scored_df.withColumn(
        "risk_score",
        F.least(F.lit(100.0), (F.col("anomaly_score") / threshold) * 50)
    ).withColumn(
        "is_anomalous",
        F.col("anomaly_score") > threshold
    )
    
    # Filter to only return highly suspicious sessions
    suspicious_sessions = final_df.filter(F.col("is_anomalous") == True)
    
    return suspicious_sessions
