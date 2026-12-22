resource "aws_lb_listener" "a" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_lb_listener" "b" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
resource "aws_kms_key" "k" {
  customer_master_key_spec = "RSA_2048"
}
resource "tls_private_key" "t" {
  algorithm = "RSA"
  rsa_bits  = 1024
}
