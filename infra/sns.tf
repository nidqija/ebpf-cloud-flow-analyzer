// variable alert email to receive ebpf anomaly alerts.
variable "alert_email"{
    description = "email address to receive ebpf anomaly alerts"
    type = string
}

// resource for sns topic
resource "aws_sns_topic" "alerts"{
    name = "ebpf-agents-alert"
}


// resource to define the type of topic subscription
resource "aws_sns_topic_subscription" "email"{
    topic_arn = aws_sns_topic.alerts.arn
    protocol = "email"
    endpoint = var.alert_email
}

// output the sns topic alerts arn
output "sns_topic_arn"{
    value = aws_sns_topic.alerts.arn
}
