provider "aws" {
  region     = "ap-south-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"   # AWS documentation example key, not real
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "assets" {
  bucket = "demo-assets"
  acl    = "public-read"
}

resource "aws_db_instance" "main" {
  engine              = "mysql"
  publicly_accessible = true
  storage_encrypted   = false
  password            = "hunter2hunter2"
}

resource "aws_ebs_volume" "data" {
  availability_zone = "ap-south-1a"
  size              = 20
}
