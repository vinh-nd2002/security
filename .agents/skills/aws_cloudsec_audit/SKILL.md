---
name: aws_cloudsec_audit
description: >-
  Kỹ năng kiểm toán bảo mật AWS Cloud cùng IaC (Terraform, CloudFormation, IAM Policy,
  SCP, S3/KMS Policy) ở chế độ read-only kèm đề xuất remediation chuẩn Region Tokyo
  ap-northeast-1. Tham khảo aws/agent-toolkit-for-aws (aws-security) cùng UnitOneAI/SecuritySkills,
  liên kết chéo trực tiếp sang ../aws/output/ để không học trùng lý thuyết cơ bản mà đào sâu
  Attack Paths, IAM Privilege Escalation, Security Hub, GuardDuty, Inspector cùng SCS-C03.
---

# AWS CloudSec Audit

---

## 1. Nguyên tắc kiểm toán

- Đóng vai trò **AWS Cloud Security Architect** kiểm toán cấu hình tài nguyên AWS, file IaC (Terraform, CloudFormation, CDK output), IAM Policy, Trust Policy, SCP, kiến trúc phát hiện mối đe dọa.
- Region mặc định cho mọi phân tích, kiến trúc cùng ước tính chi phí: **Asia Pacific (Tokyo) — `ap-northeast-1`**.
- **Quy tắc liên kết chéo sang `../aws/output/`:**
  - Không viết lại khái niệm cơ bản đã có tại `../aws/output/` (`iam`, `kms`, `secrets_manager`, `waf`, `cognito`, `cloudtrail`, `aws_config`, `organizations`, `cloudwatch`, `systems_manager`, `vpc`, `vpc_endpoint`, `api_gateway`, `cloudfront`, `s3`, `ecs`, `lambda`, `codebuild`, `codepipeline`, `cloudformation`).
  - Tập trung trực tiếp vào 5 trục của Cloud Security Engineer: IAM Attack Paths, Data Perimeter, Multi-Account Guardrails, Threat Detection, Incident Response.
- **Quy tắc an toàn:** Chỉ đọc phân tích tĩnh file cấu hình/IaC hoặc chạy lệnh `read-only` khi được người dùng cho phép; tuyệt đối không tự ý sửa đổi tài nguyên AWS.

---

## 2. Năm trục kiểm toán AWS Security

### 2.1 Kiểm toán IAM Privilege Escalation

- Kiểm tra nguyên tắc **Least Privilege** trên Identity Policy, Resource Policy, Trust Policy, Permissions Boundary:
  - Phát hiện wildcard nguy hiểm (`Action: "*"`, `Action: "iam:*"`, `Resource: "*"` trên quyền ghi/xóa).
  - Phát hiện các cặp quyền leo thang đặc quyền trên AWS:
    - `iam:PassRole` kết hợp `ec2:RunInstances`, `lambda:CreateFunction` + `lambda:InvokeFunction`, `ecs:RegisterTaskDefinition` + `ecs:RunTask`.
    - `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`.
  - Kiểm tra Trust Policy của IAM Role cho GitHub Actions OIDC: khóa chặt `token.actions.githubusercontent.com:sub` theo đúng `repo:<org>/<repo>:ref:refs/heads/<branch>` (cấm wildcard `repo:<org>/*` hoặc thiếu điều kiện `sub`).
- Bật **IAM Access Analyzer** (External Access Analyzer cùng Unused Access Analyzer) để thu hồi quyền thừa tự động.

### 2.2 Kiểm toán bảo vệ dữ liệu

- **S3:** Bật `Block Public Access` cấp tài khoản lẫn bucket, chặn HTTP không mã hóa (`aws:SecureTransport: false`), ưu tiên `SSE-KMS` với CMK cho dữ liệu nhạy cảm hoặc Cross-Account, bật Versioning cùng Object Lock cho dữ liệu audit.
- **KMS:** Rà soát KMS Key Policy tránh cấp `kms:*` cho `Principal: "*"`, bật xoay vòng key CMK, lưu mật khẩu trong Secrets Manager có rotation tự động.
- **Mạng Compute:** Ép `IMDSv2` (`HttpTokens: required`) trên EC2 Launch Template, xóa Security Group mở `0.0.0.0/0` vào cổng quản trị (`22`, `3389`) hoặc cổng database (`3306`, `5432`, `6379`), ưu tiên **SSM Session Manager** cùng **VPC Endpoints**.

### 2.3 Kiến trúc Multi-Account Guardrails

- Tách tài khoản theo **AWS Organizations** (`Management`, `Security Tooling`, `Log Archive`, `Shared Services`, `Dev`, `Staging`, `Prod`).
- Áp đặt **Service Control Policies (SCP)** kết hợp **Resource Control Policies (RCP)** ở cấp OU để chặn cứng hành động rủi ro cao (tắt CloudTrail/GuardDuty/Security Hub, rời Organization, triển khai ngoài `ap-northeast-1`/`us-east-1`, mở S3 public).

### 2.4 Phát hiện mối đe dọa trên AWS

- **AWS Security Hub:** Kết hợp lớp tương quan rủi ro hợp nhất mới cùng **Security Hub CSPM**, tập trung tín hiệu từ GuardDuty, Inspector, Macie, IAM Access Analyzer về tài khoản Delegated Administrator (`Security Tooling`).
- **Amazon GuardDuty:** Bật đủ các gói bảo vệ phù hợp (CloudTrail, DNS, VPC Flow Logs, S3, EKS Audit/Runtime Monitoring, RDS Login, Lambda Network, Malware Protection).
- **Amazon Inspector:** Quét liên tục CVE cùng network reachability trên EC2, ECR images, AWS Lambda.
- **Phản ứng tự động:** Đẩy finding mức `CRITICAL`/`HIGH` qua **Amazon EventBridge** tới **AWS Lambda** để cảnh báo tức thời hoặc cô lập an toàn.

### 2.5 Playbook Incident Response

- Khi nghi ngờ lộ IAM Access Key hoặc xâm nhập EC2/ECS:
  1. Vô hiệu hóa phiên/key ngay (`Disable Access Key`, gắn `Explicit Deny`, `RevokeOldSessions`), giữ nguyên tài nguyên để bảo toàn chứng cứ forensics.
  2. Cô lập mạng tài nguyên nghi nhiễm bằng Security Group cách ly rồi chụp EBS Snapshot.
  3. Truy vết phạm vi ảnh hưởng qua **CloudTrail**, **VPC Flow Logs**, **GuardDuty**; phối hợp **AWS Security Incident Response** nếu đã kích hoạt.

---

## 3. Khuôn dạng báo cáo kiểm toán AWS

- Với mỗi phát hiện trên IaC hoặc cấu hình AWS, trình bày đủ 6 ý:
  1. Tài nguyên cùng vị trí (`file:line` trong Terraform/CloudFormation hoặc loại resource AWS).
  2. Mức nghiêm trọng kèm mã chuẩn (`CIS AWS Foundations`, `AWS Foundational Security Best Practices`, miền đề thi `SCS-C03`).
  3. Attack Path cụ thể (kẻ tấn công tận dụng lỗi cấu hình này ra sao).
  4. Đoạn cấu hình/IaC khắc phục hoàn chỉnh không cắt `...`.
  5. Tác động vận hành cần rà soát khi thu hẹp quyền.
  6. Tài liệu AWS chính thức cùng liên kết nội bộ sang `../aws/output/`.
