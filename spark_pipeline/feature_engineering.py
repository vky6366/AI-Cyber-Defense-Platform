from pyspark.sql import DataFrame
from pyspark.sql.functions import col, sum as spark_sum, count, collect_list, when, max as spark_max, min as spark_min, unix_timestamp, coalesce, lit
import pyspark.sql.functions as F

def extract_features(df: DataFrame) -> DataFrame:
    """
    Groups raw logs by IP address to create 'sessions' and extracts numerical features
    for machine learning anomaly detection.
    """
    
    # Ensure timestamp is proper
    df = df.withColumn("ts", F.to_timestamp(col("timestamp")))
    
    # Calculate Features per IP
    features_df = df.groupBy("ip").agg(
        # Login counts
        spark_sum(when(col("event") == "login_failed", 1).otherwise(0)).alias("failed_login_count"),
        spark_sum(when(col("event") == "login_success", 1).otherwise(0)).alias("successful_login_count"),
        
        # Data Transfer
        spark_sum(coalesce(col("bytes_transferred"), lit(0))).alias("total_bytes_transferred"),
        
        # Command counts
        spark_sum(when(col("cmdline").isNotNull(), 1).otherwise(0)).alias("command_count"),
        
        # Gather context for LLM
        collect_list(when(col("cmdline").isNotNull(), col("cmdline"))).alias("commands_executed"),
        
        # Collect raw events to send to the LangGraph backend if anomalous
        collect_list(F.struct(
            col("timestamp"),
            col("user"),
            col("event"),
            col("reason"),
            col("cmdline"),
            col("file_path"),
            col("bytes_transferred")
        )).alias("raw_logs"),
        
        # Session duration
        (unix_timestamp(spark_max(col("ts"))) - unix_timestamp(spark_min(col("ts")))).alias("session_duration_seconds")
    )
    
    # Fill nulls with 0
    features_df = features_df.fillna(0, subset=["failed_login_count", "successful_login_count", "total_bytes_transferred", "command_count"])
    
    return features_df
