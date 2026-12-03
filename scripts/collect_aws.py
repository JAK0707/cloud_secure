"""Optional read-only collector: builds an S3 inventory JSON for cloudsec from a live account.

Requires: pip install boto3, and credentials with s3:ListAllMyBuckets, s3:GetBucket* (read-only).
Usage:    python scripts/collect_aws.py > s3_inventory.json
NOTE: written for convenience; review before use. Never commit the output if it contains real names.
"""
import json
import boto3
from botocore.exceptions import ClientError


def main():
    s3 = boto3.client("s3")
    out = []
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        item = {"Name": name, "PublicAccessBlock": {}, "Encryption": None,
                "Versioning": None, "Logging": False}
        try:
            item["PublicAccessBlock"] = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError:
            pass
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            item["Encryption"] = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        except ClientError:
            pass
        try:
            item["Versioning"] = s3.get_bucket_versioning(Bucket=name).get("Status")
        except ClientError:
            pass
        try:
            item["Logging"] = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
        except ClientError:
            pass
        out.append(item)
    print(json.dumps({"Buckets": out}, indent=2))


if __name__ == "__main__":
    main()
