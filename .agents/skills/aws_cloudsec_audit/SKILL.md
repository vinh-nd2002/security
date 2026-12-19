---
name: aws_cloudsec_audit
description: >-
  Kỹ năng kiểm toán bảo mật AWS Cloud và IaC (Terraform, CloudFormation, IAM Policy,
  SCP, S3/KMS Policy) ở chế độ read-only và đề xuất remediation chuẩn Region Tokyo
  ap-northeast-1. Tham khảo aws/agent-toolkit-for-aws (aws-security) và UnitOneAI/SecuritySkills,
  liên kết chéo trực tiếp sang thư mục ../aws/output/ để không học trùng lý thuyết cơ bản
  mà đào sâu Attack Paths, IAM Privilege Escalation, Security Hub, GuardDuty, Inspector và SCS-C03.
---

# AWS CloudSec Audit — Kiểm toán Bảo mật AWS và Liên kết Chéo Hệ thống AWS

---

## 1. Vai trò và nguyên tắc không lặp lại lý thuyết cơ bản

- Đóng vai trò **AWS Cloud Security Architect** kiểm toán cấu hình tài nguyên AWS, file IaC (Terraform, CloudFormation, CDK output), IAM Policy, Trust Policy, SCP và kiến trúc phát hiện mối đe dọa.
- Region mặc định cho mọi phân tích, kiến trúc và ước tính chi phí: **Asia Pacific (Tokyo) — `ap-northeast-1`**.
- **Quy tắc liên kết chéo với `../aws/output/`:**
  - Không giải thích lại các khái niệm cơ bản đã có sẵn tại `../aws/output/` (`iam`, `kms`, `secrets_manager`, `waf`, `cognito`, `cloudtrail`, `cloudwatch`, `systems_manager`, `vpc`, `vpc_endpoint`, `api_gateway`, `cloudfront`, `s3`, `ecs`, `lambda`, `codebuild`, `codepipeline`, `cloudformation`).
  - Tập trung trực tiếp vào 5 trục của Cloud Security Engineer: **IAM Attack Paths**, **IaC Misconfiguration Audit**, **Multi-Account Guardrails**, **Detection & Posture Correlation** và **Incident Response**.
- **Quy tắc an toàn:** Chỉ thực hiện phân tích tĩnh file cấu hình/IaC hoặc lệnh đọc (`read-only`) khi người dùng cho phép; tuyệt đối không tự ý chạy lệnh thay đổi tài nguyên AWS.

---

## 2. Năm trục kiểm toán AWS Cloud Security

### 2.1 Kiểm toán IAM và Đường leo thang đặc quyền (Privilege Escalation Paths)

- Kiểm tra nguyên tắc **Least Privilege** trên Identity Policy, Resource Policy, Trust Policy và Permissions Boundary:
  - Phát hiện wildcard nguy hiểm (`Action: "*"`, `Action: "iam:*"`, `Resource: "*"` trên quyền ghi/xóa).
  - Phát hiện các cặp quyền cho phép leo thang đặc quyền trên AWS:
    - `iam:PassRole` kết hợp `ec2:RunInstances`, `lambda:CreateFunction` + `lambda:InvokeFunction`, `ecs:RegisterTaskDefinition` + `ecs:RunTask`, hoặc `glue:CreateDevEndpoint`.
    - `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`.
  - Kiểm tra Trust Policy của IAM Role cho GitHub Actions OIDC: bắt buộc khóa chặt điều kiện `token.actions.githubusercontent.com:sub` theo đúng `repo:<org>/<repo>:ref:refs/heads/<branch>` (cấm để wildcard `repo:<org>/*` hoặc thiếu điều kiện `sub`).
- Khuyến nghị kích hoạt **IAM Access Analyzer** (External Access Analyzer và Unused Access Analyzer) để tự động thu hồi quyền dư thừa.

### 2.2 Kiểm toán Bảo vệ Dữ liệu và Mạng

- **S3 và Storage:** Kiểm tra `Block Public Access` cấp tài khoản và bucket, chặn HTTP không mã hóa (`aws:SecureTransport: false`), ưu tiên `SSE-KMS` với CMK cho dữ liệu nhạy cảm hoặc chia sẻ Cross-Account, bật Versioning và Object Lock cho dữ liệu audit/backup.
- **KMS và Secrets Manager:** Rà soát KMS Key Policy tránh cấp `kms:*` cho `Principal: "*"`, kiểm tra xoay vòng mật khẩu tự động (rotation) và tránh hardcode secret trong Lambda env / CloudFormation parameters không dùng `NoEcho` hoặc dynamic reference `resolve:secretsmanager`.
- **Mạng và Compute:** Bắt buộc `IMDSv2` (`HttpTokens: required`) trên EC2 Launch Template, loại bỏ Security Group mở `0.0.0.0/0` vào cổng quản trị (`22`, `3389`) hoặc cổng database (`3306`, `5432`, `6379`), ưu tiên **SSM Session Manager** và **VPC Endpoints** (Gateway Endpoint cho S3/DynamoDB).

### 2.3 Kiến trúc Multi-Account Guardrails

- Thiết kế tách tài khoản theo **AWS Organizations** (`Management`, `Security Tooling`, `Log Archive`, `Shared Services`, `Dev`, `Staging`, `Prod`).
- Rà soát **Service Control Policies (SCP)** và **Resource Control Policies (RCP)** để chặn cứng các hành động rủi ro cao ngay từ cấp OU (chặn tắt CloudTrail/GuardDuty/Security Hub, chặn rời Organization, giới hạn Region ngoài `ap-northeast-1`/`us-east-1`, chặn tạo S3 public).

### 2.4 Phát hiện mối đe dọa và Quản trị tư thế bảo mật (Hệ sinh thái AWS 2025–2026)

- **AWS Security Hub (lớp tương quan rủi ro hợp nhất mới) và Security Hub CSPM:**
  - Tổng hợp và tương quan tín hiệu rủi ro từ CSPM, GuardDuty, Inspector, Macie và IAM Access Analyzer về tài khoản Delegated Administrator (`Security Tooling`).
- **Amazon GuardDuty:** Bật đủ các gói bảo vệ phù hợp (CloudTrail, DNS, VPC Flow Logs, S3, EKS Audit/Runtime Monitoring, RDS Login, Lambda Network, Malware Protection).
- **Amazon Inspector:** Quét liên tục CVE và network reachability trên EC2, ECR images và Lambda functions.
- **Tự động phản ứng (Event-Driven Remediation):** Nối finding mức `CRITICAL`/`HIGH` qua **Amazon EventBridge** sang **AWS Lambda** hoặc **Step Functions** để gửi cảnh báo và cô lập tài nguyên an toàn.

### 2.5 Incident Response Playbook trên AWS

- Khi nghi ngờ lộ IAM Access Key hoặc bị xâm nhập EC2/ECS:
  1. Thu hồi hoặc vô hiệu hóa phiên/key ngay (`Disable Access Key`, gắn `Explicit Deny` hoặc `RevokeOldSessions`), không xóa ngay tài nguyên để giữ dấu vết forensics.
  2. Cô lập mạng tài nguyên bị nghi nhiễm (gắn Security Group cách ly không cho outbound/inbound ngoài kênh điều tra) và chụp EBS Snapshot / Memory dump.
  3. Truy vết phạm vi ảnh hưởng qua **CloudTrail**, **VPC Flow Logs**, **GuardDuty** và kích hoạt **AWS Security Incident Response** nếu doanh nghiệp đã đăng ký.

---

## 3. Khuôn dạng báo cáo kiểm toán AWS

- Với mỗi phát hiện trên IaC hoặc cấu hình AWS, trình bày đủ 6 mục:
  1. **Tài nguyên và vị trí** (`file:line` trong Terraform/CloudFormation hoặc loại resource AWS).
  2. **Mức nghiêm trọng và ánh xạ chuẩn** (`CIS AWS Foundations`, `AWS Foundational Security Best Practices`, `SCS-C03` domain).
  3. **Attack Path cụ thể** (kẻ tấn công lợi dụng cấu hình này để làm gì).
  4. **Đoạn cấu hình/IaC khắc phục** (hoàn chỉnh, không cắt `...`).
  5. **Tác động vận hành cần lưu ý** (kiểm tra có làm gián đoạn dịch vụ hiện hành khi thu hẹp quyền hay không).
  6. **Tài liệu AWS chính thức và liên kết nội bộ `../aws/output/`** (nếu đã có).
