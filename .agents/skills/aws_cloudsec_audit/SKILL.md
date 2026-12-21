---
name: aws_cloudsec_audit
description: >-
  Kỹ năng kiểm toán bảo mật Cloud, IaC (Terraform, CloudFormation) cùng quản trị bí mật bao phủ
  Session 26: Shared Responsibility Model, AWS IAM Privilege Escalation, Cloud Misconfigurations,
  Terraform IaC scanning (Checkov, Trivy), di chuyển secret sang Vault hoặc AWS Secrets Manager,
  OIDC Federation từ CI/CD sang Cloud, Multi-Account Guardrails (SCP/RCP), Security Hub,
  GuardDuty, Inspector cùng chuẩn AWS SCS-C03 tại Region Tokyo ap-northeast-1 với liên kết chéo
  trực tiếp sang ../aws/output/.
---

# AWS CloudSec Audit

---

## 1. Nguyên tắc kiểm toán

- Đóng vai trò **Cloud Security Architect** kiểm toán kiến trúc Cloud, file IaC (Terraform, CloudFormation, CDK output), IAM Policy, Trust Policy, SCP, quản lý bí mật (Vault / Secrets Manager) và kiến trúc phát hiện mối đe dọa.
- Region mặc định cho mọi phân tích AWS cùng ước tính chi phí: **Asia Pacific (Tokyo) — `ap-northeast-1`**.
- **Mô hình trách nhiệm chia sẻ (Shared Responsibility Model — Session 26):**
  - Nhà cung cấp Cloud chịu trách nhiệm **Security OF the Cloud** (phần cứng vật lý, hypervisor, hạ tầng mạng toàn cầu).
  - Khách hàng chịu trách nhiệm **Security IN the Cloud** (IAM, phân quyền bucket/database, mã hóa dữ liệu, bảo mật ứng dụng, cấu hình mạng Security Group/VPC, quản lý secret, bản vá OS/container).
  - Tỷ lệ trách nhiệm thay đổi theo mô hình triển khai: IaaS (EC2) khách hàng quản trị nhiều nhất, giảm dần sang PaaS/Container (ECS Fargate, RDS) và Serverless (Lambda, S3), nhưng **dữ liệu và IAM luôn thuộc trách nhiệm khách hàng**.
- **Quy tắc liên kết chéo sang `../aws/output/`:**
  - Không viết lại khái niệm cơ bản đã có tại `../aws/output/` (`iam`, `kms`, `secrets_manager`, `waf`, `cognito`, `cloudtrail`, `aws_config`, `organizations`, `cloudwatch`, `systems_manager`, `vpc`, `vpc_endpoint`, `api_gateway`, `cloudfront`, `s3`, `ecs`, `lambda`, `codebuild`, `codepipeline`, `cloudformation`).
  - Tập trung trực tiếp vào 6 trục thực chiến: IAM Attack Paths, Data Perimeter, IaC Scanning & Secrets Vault, Multi-Account Guardrails, Threat Detection, Incident Response.
- **Quy tắc an toàn:** Chỉ đọc phân tích tĩnh file cấu hình/IaC hoặc chạy lệnh `read-only` khi được người dùng cho phép; tuyệt đối không tự ý sửa đổi tài nguyên Cloud.

---

## 2. Sáu trục kiểm toán Cloud Security

### 2.1 Kiểm toán IAM Privilege Escalation

- Kiểm tra nguyên tắc **Least Privilege** trên Identity Policy, Resource Policy, Trust Policy, Permissions Boundary:
  - Phát hiện wildcard nguy hiểm (`Action: "*"`, `Action: "iam:*"`, `Resource: "*"` trên quyền ghi/xóa).
  - Phát hiện các cặp quyền leo thang đặc quyền trên AWS:
    - `iam:PassRole` kết hợp `ec2:RunInstances`, `lambda:CreateFunction` + `lambda:InvokeFunction`, `ecs:RegisterTaskDefinition` + `ecs:RunTask`.
    - `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`.
  - Kiểm tra Trust Policy của **CI-to-Cloud OIDC Federation** (GitHub Actions, GitLab CI): khóa chặt `sub` theo đúng `repo:<org>/<repo>:ref:refs/heads/<branch>` hoặc `project_path:<group>/<project>:ref_type:branch:ref:<branch>` (cấm wildcard `repo:<org>/*` hoặc thiếu điều kiện `sub` và `aud`).
- Bật **IAM Access Analyzer** (External Access Analyzer cùng Unused Access Analyzer) để thu hồi quyền thừa tự động.

### 2.2 Kiểm toán IaC Terraform

- Quét file `.tf` và CloudFormation bằng `checkov -d .` cùng `trivy config .` ngay trên Pull Request trước khi `terraform apply`.
- Nhóm lỗi IaC phổ biến cần kiểm tra trước tiên:
  - S3 bucket thiếu `aws_s3_bucket_public_access_block`, thiếu mã hóa SSE-KMS, thiếu versioning.
  - Security Group mở `0.0.0.0/0` vào cổng quản trị (`22`, `3389`) hoặc database (`3306`, `5432`, `6379`).
  - RDS đặt `publicly_accessible = true` hoặc `storage_encrypted = false`.
  - EC2 Launch Template thiếu `metadata_options { http_tokens = "required" }` (`IMDSv2`) và `http_put_response_hop_limit = 1`.
  - Chứa mật khẩu/API key dạng plaintext trong file `.tf`, `terraform.tfvars` hoặc lộ trong `terraform.tfstate` (state bắt buộc lưu ở remote backend có mã hóa và khóa truy cập).

### 2.3 Quản trị bí mật bằng Vault

- **Quy trình di chuyển bí mật ra khỏi mã nguồn và file config:**
  1. Thu hồi (revoke) và tạo lại (rotate) ngay mọi secret từng lọt vào Git hoặc file config tĩnh.
  2. Lưu bí mật vào **HashiCorp Vault** hoặc **AWS Secrets Manager** (kèm KMS CMK và bật rotation tự động cho DB credentials).
  3. Ứng dụng xác thực động vào Vault/Secrets Manager bằng Workload Identity (IAM Role cho EC2/ECS, EKS Pod Identity, OIDC JWT) thay vì nhúng static token trong biến môi trường.
  4. Không coi biến môi trường (`env`) hay Kubernetes `Secret` thuần Base64 là vùng lưu trữ an toàn tuyệt đối (dễ lộ qua crash dump, `/proc/<pid>/environ`, log debug).
- **Bảo vệ dữ liệu S3 / KMS:** Bật `Block Public Access` cấp tài khoản lẫn bucket, chặn HTTP không mã hóa (`aws:SecureTransport: false`), ưu tiên `SSE-KMS` với CMK, rà soát KMS Key Policy tránh cấp `kms:*` cho `Principal: "*"`.

### 2.4 Kiến trúc Multi-Account Guardrails

- Tách tài khoản theo **AWS Organizations** (`Management`, `Security Tooling`, `Log Archive`, `Shared Services`, `Dev`, `Staging`, `Prod`).
- Áp đặt **Service Control Policies (SCP)** kết hợp **Resource Control Policies (RCP)** ở cấp OU để chặn cứng hành động rủi ro cao (tắt CloudTrail/GuardDuty/Security Hub, rời Organization, triển khai ngoài `ap-northeast-1`/`us-east-1`, mở S3 public).

### 2.5 Phát hiện mối đe dọa trên AWS

- **AWS Security Hub:** Kết hợp lớp tương quan rủi ro hợp nhất cùng **Security Hub CSPM**, tập trung tín hiệu từ GuardDuty, Inspector, Macie, IAM Access Analyzer về tài khoản Delegated Administrator (`Security Tooling`).
- **Amazon GuardDuty:** Bật đủ các gói bảo vệ phù hợp (CloudTrail, DNS, VPC Flow Logs, S3, EKS Audit/Runtime Monitoring, RDS Login, Lambda Network, Malware Protection).
- **Amazon Inspector:** Quét liên tục CVE cùng network reachability trên EC2, ECR images, AWS Lambda.
- **Phản ứng tự động:** Đẩy finding mức `CRITICAL`/`HIGH` qua **Amazon EventBridge** tới **AWS Lambda** để cảnh báo tức thời hoặc cô lập an toàn.

### 2.6 Playbook Incident Response

- Khi nghi ngờ lộ IAM Access Key hoặc xâm nhập EC2/ECS:
  1. Vô hiệu hóa phiên/key ngay (`Disable Access Key`, gắn `Explicit Deny`, `RevokeOldSessions`), giữ nguyên tài nguyên để bảo toàn chứng cứ forensics.
  2. Cô lập mạng tài nguyên nghi nhiễm bằng Security Group cách ly rồi chụp EBS Snapshot.
  3. Truy vết phạm vi ảnh hưởng qua **CloudTrail**, **VPC Flow Logs**, **GuardDuty**; phối hợp **AWS Security Incident Response** nếu đã kích hoạt.

---

## 3. Khuôn dạng trình bày phát hiện Cloud

- Với mỗi phát hiện trên IaC hoặc cấu hình Cloud, trình bày đủ 6 ý:
  1. Tài nguyên cùng vị trí (`file:line` trong Terraform/CloudFormation hoặc loại resource AWS).
  2. Mức nghiêm trọng kèm mã chuẩn (`CIS AWS Foundations`, `AWS Foundational Security Best Practices`, miền `SCS-C03`).
  3. Attack Path cụ thể (kẻ tấn công tận dụng lỗi cấu hình này ra sao).
  4. Đoạn cấu hình/IaC khắc phục hoàn chỉnh không cắt `...`.
  5. Tác động vận hành cần rà soát khi thu hẹp quyền.
  6. Tài liệu chính thức cùng liên kết nội bộ sang `../aws/output/`.
