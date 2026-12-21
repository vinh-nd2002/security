# Quy trình Codex Security

> [!NOTE]
> Tổng hợp lý thuyết Session 17, 21, 22 cùng 28 về ứng dụng **OpenAI Codex Security** (`@openai/codex-security` CLI, Codex desktop app plugin và Pull Request scan) trong kiểm toán mã nguồn có kiểm duyệt bởi con người.

---

## 1. Khác biệt cốt lõi với SAST truyền thống

- **SAST theo mẫu cú pháp (Semgrep, ESLint Security):**
  - Chạy nhanh, có tính tất định cao (cùng input luôn ra cùng kết quả), mạnh về ép quy tắc nội bộ công ty, nhưng dễ tạo nhiều cảnh báo giả khi thiếu ngữ cảnh kiến trúc hoặc bỏ sót lỗ hổng logic nhiều tệp.
- **Codex Security (`@openai/codex-security`):**
  - Vận hành như một AI security agent đọc ngữ cảnh toàn repository để giảm nhiễu và đề xuất bản vá cụ thể theo chu trình 5 pha khép kín.
  - Hai lớp công cụ bổ trợ nhau chứ không thay thế nhau: Semgrep giữ cổng kiểm tra nhanh tất định, Codex Security tìm lỗi liên hàm và xác minh khả năng khai thác.

---

## 2. Chu trình 5 bước vận hành Codex Security

```mermaid
flowchart LR
    TM["1. Threat Model<br/>(Đọc kiến trúc + Trust Boundaries)"] --> SC["2. Scan<br/>(Full repo hoặc PR diff)"]
    SC --> VA["3. Validate<br/>(Xác minh khả năng khai thác)"]
    VA --> PA["4. Patch<br/>(Đề xuất bản vá tối thiểu)"]
    PA --> RV["5. Revalidate<br/>(Chạy lại test + xác minh hết lỗi)"]
    RV --> HR["6. Human Review<br/>(AppSec + Dev phê duyệt)"]

    style TM fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style SC fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style VA fill:#FFF8E1,stroke:#F57F17,stroke-width:2px,color:#E65100
    style PA fill:#FFE0B2,stroke:#E65100,stroke-width:2px,color:#BF360C
    style RV fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style HR fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

1. **Threat Model:** Agent đọc mã nguồn xác định Assets, Entry Points, Trust Boundaries và các luồng nhạy cảm trước khi quét.
2. **Scan:** Quét toàn bộ repository hoặc quét vi sai trên commit/Pull Request để tìm ứng viên lỗ hổng bám theo Threat Model.
3. **Validate:** Xác minh trong môi trường cô lập hoặc suy luận kiểm chứng xem ứng viên lỗ hổng có thật sự bị khai thác hay bị chặn bởi middleware phía trước.
4. **Patch:** Sinh đoạn code vá đề xuất kèm giải thích nguyên nhân gốc.
5. **Revalidate:** Kiểm tra lại xem bản vá có triệt tiêu đúng lỗ hổng vừa xác minh và không làm hỏng unit test sẵn có hay không.

---

## 3. Tiêu chí con người bắt buộc kiểm duyệt

- **Kiểm chứng phát hiện (chống AI Hallucination):**
  - Mở trực tiếp `file:line` kiểm tra đường `Source → Sink` có tồn tại thật không; xác minh không bỏ qua reverse proxy, WAF hoặc validator nằm ngoài ngữ cảnh agent đọc.
- **Kiểm duyệt bản vá tối thiểu (Minimal Fix):**
  - Bản vá chỉ thay đổi đúng phần sửa nguyên nhân gốc, không refactor lan man sang logic không liên quan.
  - Không làm suy giảm tính năng hợp lệ, không đưa vào thư viện lạ (kiểm tra chống **Slopsquatting**), không tạo lỗ hổng phụ (ví dụ thay SQLi bằng regex gây ReDoS).
  - Bắt buộc đi kèm test case chứng minh payload cũ bị chặn và luồng hợp lệ vẫn pass trước khi approve PR.
- **Quy tắc dữ liệu an toàn:**
  - Chỉ chạy Codex Security trên mã nguồn được tổ chức phê duyệt (ISMS), không để secret production trong repository hoặc biến môi trường runner gửi ra ngoài không kiểm soát.
