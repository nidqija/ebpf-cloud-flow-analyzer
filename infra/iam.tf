// add aws iam policy to attach with ec2 instance
data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }

}


// define the policy ebpf agents will do 
resource "aws_iam_role" "ebpf_agent" {
  name               = "ebpf-agent-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

// define the permissions for ebpf , will only read by opentofu
data "aws_iam_policy_document" "quarantine_policy" {


  statement {
    sid       = "AllowModifyInstanceSecurityGroup"
    actions   = ["ec2:ModifyInstanceAttribute"]
    resources = [
      data.aws_instance.target.arn,
      aws_security_group.agent_quarantine.arn,
      aws_security_group.agent_normal.arn,
      ]
  }


  statement {
    sid       = "AllowDescribeInstances"
    actions   = ["ec2:DescribeInstances"]
    resources = ["*"]
  }

  // add iam policty to allow publish alerts to aws sns topic
  // this is for any critical announcement 
  statement {
    sid = "AllowPublishAlerts"
    actions = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

// define policy that will be attached to ec2 instance
resource "aws_iam_role_policy" "ebpf_agent_quarantine" {
  name   = "ebpf-agent-quarantine-policy"
  role   = aws_iam_role.ebpf_agent.id
  policy = data.aws_iam_policy_document.quarantine_policy.json
}


// introduce profile to ec2 instance, which is an ebpf agent
resource "aws_iam_instance_profile" "ebpf_agent" {
  name = "ebpf-agent-profile"
  role = aws_iam_role.ebpf_agent.name
}