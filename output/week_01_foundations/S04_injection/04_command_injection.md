# Lỗ hổng OS Command Injection

---

## 1. Khái niệm

- **Hiểu đơn giản là:** Ứng dụng ghép dữ liệu không tin cậy vào chuỗi lệnh rồi giao cho trình thông dịch hệ điều hành thực thi, khiến dữ liệu bị biến thành lệnh hệ thống mới và dẫn thẳng tới **RCE** *(Remote Code Execution — thực thi mã lệnh tùy ý từ xa trên máy chủ)*.
- Trong nhiều hệ thống web, dịch vụ nền cần gọi công cụ dòng lệnh có sẵn như `pdftoppm`, `ImageMagick`, `ffmpeg`, `git` hoặc `tar` để xử lý tệp mà không phải tự viết lại thuật toán. Trên `DocShare`, tiến trình `Thumbnail Worker` gọi tiện ích chuyển đổi PDF sang ảnh xem trước cho từng tài liệu được tải lên.
- Các khái niệm nền tảng cần nắm rõ:
  - **OS Shell** *(trình thông dịch dòng lệnh như `/bin/sh` trên Linux/macOS hay `cmd.exe` trên Windows)*:
    - Thành phần đọc một chuỗi văn bản, tách thành các câu lệnh riêng biệt rồi khởi chạy lần lượt từng tiến trình.
  - **Metacharacter** *(ký tự điều khiển cú pháp)*:
    - Ký tự đặc biệt như `;`, `|`, `&`, `>` mang ý nghĩa cú pháp đối với shell thay vì chỉ là dữ liệu chữ bình thường.
  - **Command Substitution** *(thay thế lệnh)*:
    - Cơ chế của shell thực thi một lệnh con lồng bên trong chuỗi rồi chèn kết quả đầu ra vào dòng lệnh chính.
  - **argv Array** *(mảng tham số dòng lệnh)* cùng lời gọi hệ thống **`execve`**:
    - Cơ chế nhân hệ điều hành nhận riêng tên chương trình thực thi cùng từng phần tử tham số độc lập mà không qua bước phân tích chuỗi của shell.
  - **Argument Injection** *(tiêm tham số tùy chọn)*:
    - Tình huống dữ liệu người dùng bắt đầu bằng dấu gạch ngang `-` bị chính chương trình đích diễn giải thành cờ cấu hình thay vì giá trị dữ liệu.
  - **Option Terminator** *(dấu kết thúc tùy chọn `--`)*:
    - Quy ước chuẩn POSIX báo cho chương trình đích coi mọi tham số đứng sau `--` là giá trị thuần túy, không phải cờ tùy chọn.
  - **Blocklist** *(danh sách chặn)*:
    - Cách phòng thủ liệt kê các ký tự hoặc mẫu bị cấm thay vì chỉ định chặt định dạng hợp lệ.
- **Ví dụ thực tế trên DocShare:**
  - Khi `Thumbnail Worker` nhận tên tệp tài liệu do người dùng đặt rồi nối trực tiếp vào chuỗi gọi `pdftoppm`, bộ phân tích của shell không phân biệt được ranh giới giữa tên tệp với toán tử tách lệnh.
- **Tác động thực tế khi làm sai:**
  - Kẻ tấn công chiếm quyền thực thi lệnh trên máy chủ với đúng quyền của tiến trình ứng dụng, từ đó đọc bí mật cấu hình, truy cập cơ sở dữ liệu hoặc mở rộng sang dịch vụ nội bộ khác.
- **Chuẩn tham chiếu:**
  - `OWASP Top 10:2025` (`A05:2025` — Injection), `OWASP ASVS v5.0.0` (`v5.0.0-1.2.5` `L1`, `v5.0.0-2.2.1` `L1`, `v5.0.0-2.2.2` `L1`, `v5.0.0-15.1.5` `L3`, `v5.0.0-15.2.5` `L3`), `OWASP WSTG v4.2` (`WSTG-v42-INPV-12`), `CWE-78` (OS Command Injection), `CWE-88` (Argument Injection).

## 2. Cơ chế hoạt động

### 2.1 Trình shell đối chiếu mảng argv

- **Vấn đề cần giải quyết:**
  - Ứng dụng cần truyền tên tệp hoặc đường dẫn vào tiến trình con mà vẫn bảo đảm dữ liệu không bao giờ bị diễn giải thành cấu trúc điều khiển lệnh.
- **Cách hoạt động từng bước:**
  - Khi gọi hàm khởi chạy chuỗi như `child_process.exec`, runtime không gọi thẳng chương trình đích mà khởi chạy `/bin/sh -c` kèm toàn bộ chuỗi lệnh đã ghép. Shell quét chuỗi từ trái sang phải để tách lệnh, mở rộng biến môi trường và thực thi toán tử điều khiển.
  - Ngược lại, khi gọi `child_process.execFile` với tùy chọn `{ shell: false }`, runtime chuyển trực tiếp đường dẫn chương trình cùng mảng `argv` cho lời gọi hệ thống `execve` của nhân hệ điều hành. Vì không có shell tham gia phân tích, mọi ký tự đặc biệt trong phần tử mảng đều được truyền nguyên vẹn dưới dạng văn bản thuần tới tiến trình đích.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone (Input)"]
        Input["Tên tệp đầu vào<br/>(Untrusted Input)"]
    end

    subgraph RiskPath["Luồng qua Shell (exec)"]
        Shell["Trình thông dịch /bin/sh -c<br/>(Tách lệnh theo metacharacter)"]
        ProcBad["Tiến trình đích + Lệnh ngoài ý muốn<br/>(Rủi ro RCE)"]
    end

    subgraph SafePath["Luồng mảng argv (execFile + shell: false)"]
        Allow["Allowlist UUID + Dấu --<br/>(Kiểm soát đầu vào)"]
        Kernel["Lời gọi hệ thống execve<br/>(Truyền thẳng mảng argv)"]
        ProcGood["Chỉ tiến trình pdftoppm<br/>(Dữ liệu thuần văn bản)"]
    end

    Input -->|"Ghép chuỗi lệnh"| Shell
    Shell -->|"Diễn giải ký tự điều khiển"| ProcBad
    Input -->|"Kiểm tra định dạng"| Allow
    Allow --x|"Từ chối đầu vào sai chuẩn"| Input
    Allow -->|"Hợp lệ"| Kernel
    Kernel -->|"Tham số cố định"| ProcGood

    style Untrusted fill:#FFEBEE,stroke:#C62828,stroke-width:2px,color:#B71C1C
    style RiskPath fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    style SafePath fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    style Input fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Shell fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style ProcBad fill:#FFCDD2,stroke:#B71C1C,stroke-width:2px,color:#B71C1C
    style Allow fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    style Kernel fill:#BBDEFB,stroke:#0D47A1,stroke-width:2px,color:#0D47A1
    style ProcGood fill:#C8E6C9,stroke:#1B5E20,stroke-width:2px,color:#1B5E20
    linkStyle default stroke:#1565C0,stroke-width:2px
```

### 2.2 Toán tử điều khiển của Shell

- **Vấn đề cần giải quyết:**
  - Hiểu cách trình shell phân tích cú pháp giúp nhận diện vì sao bất kỳ dữ liệu nào đi vào dòng lệnh shell đều có thể phá vỡ ý định ban đầu của lập trình viên.
- **Các nhóm toán tử cốt lõi trên POSIX shell:**

| Toán tử | Hành vi của trình shell | Tác động cấu trúc trên chuỗi lệnh |
| :--- | :--- | :--- |
| `;` | Kết thúc lệnh trước và chạy tiếp lệnh sau | Chèn thêm một tiến trình độc lập nối tiếp lệnh gốc |
| `\n` | Ký tự xuống dòng đóng vai trò tách lệnh mới | Tạo dòng lệnh thứ hai dù đã lọc dấu chấm phẩy |
| `&&` | Chạy lệnh sau khi lệnh trước trả mã thoát thành công | Gắn thêm hành động phụ thuộc kết quả lệnh đầu |
| `\|\|` | Chạy lệnh sau khi lệnh trước thất bại | Kích hoạt lệnh bổ sung khi đường dẫn tệp không tồn tại |
| `\|` | Chuyển luồng đầu ra chuẩn sang đầu vào chuẩn của lệnh sau | Nối tiếp tiến trình xử lý thứ hai trong cùng pipeline |
| `` `...` `` hoặc `$(...)` | Thực thi lệnh con trước rồi thay thế kết quả vào dòng lệnh | Kích hoạt lệnh con ngay cả khi giá trị nằm trong ngoặc kép |
| `>` hoặc `<` | Chuyển hướng luồng ghi hoặc đọc sang đường dẫn tệp | Ghi đè hoặc đọc tệp ngoài phạm vi xử lý dự kiến |

### 2.3 Lỗ hổng Argument Injection

- **Vấn đề cần giải quyết:**
  - Tắt shell (`shell: false`) loại bỏ được `CWE-78`, nhưng không tự động chặn `CWE-88` nếu chương trình đích vẫn phân tích cờ tùy chọn từ chính các phần tử trong mảng `argv`.
- **Cách hoạt động từng bước với ví dụ thực tế trên `DocShare`:**
  - Các tiện ích dòng lệnh theo chuẩn POSIX đọc từng phần tử `argv` và coi chuỗi mở đầu bằng `-` hoặc `--` là cờ điều khiển.
  - Ví dụ khi `Thumbnail Worker` tắt shell nhưng gọi `execFile("pdftoppm", ["-png", fileName, "out"], { shell: false })` mà không đặt `--`: nếu `fileName` là `-r` hoặc `-f`, `pdftoppm` diễn giải chuỗi đó thành tùy chọn độ phân giải hay trang bắt đầu thay vì tên tệp nguồn. Trên các công cụ như `tar` hay `git`, các cờ cấu hình tùy chọn thậm chí còn thay đổi đường dẫn ghi tệp hoặc hành vi thực thi ngoài dự kiến.
- **Cách phòng thủ triệt để:**
  - Đặt dấu kết thúc tùy chọn `--` *(hoặc cờ tương đương do công cụ quy định như `--end-of-options` trên `git`)* ngay trước toàn bộ tham số vị trí đến từ người dùng.
  - Kết hợp kiểm tra allowlist chặt hoặc sử dụng định danh tệp dạng UUID do server tự sinh để giá trị không bao giờ bắt đầu bằng dấu `-`.

### 2.4 Hạn chế của Blocklist

- **Vấn đề cần giải quyết:**
  - Nhiều lập trình viên chọn cách lọc bỏ một vài ký tự như `;`, `|`, `&` rồi vẫn giữ nguyên lệnh gọi shell, nhưng cách tiếp cận này không bền vững.
- **Lý do blocklist luôn tồn tại khe hở:**
  - Trình shell hỗ trợ nhiều cơ chế tương đương nhau về mặt ngữ nghĩa như thay thế khoảng trắng bằng biến môi trường nội bộ, chèn ký tự xuống dòng, nối chuỗi bằng dấu ngoặc hoặc mở rộng biến.
  - Quy tắc cú pháp khác biệt giữa `/bin/sh`, `bash`, `cmd.exe` và PowerShell khiến danh sách cấm viết cho môi trường này mất tác dụng ở môi trường khác.
  - Ngược lại, **Allowlist** *(danh sách cho phép)* chỉ chấp nhận đúng cấu trúc hợp lệ đã biết và từ chối toàn bộ phần còn lại, loại bỏ nhu cầu dự đoán mọi biến thể cú pháp.

### 2.5 Rủi ro tệp batch trên Windows

- **Vấn đề cần giải quyết:**
  - Trên Windows, các tệp kịch bản `.bat` và `.cmd` không thể tự chạy trực tiếp qua nhân hệ điều hành mà luôn cần `cmd.exe` thông dịch.
- **Cơ chế ảnh hưởng cùng biện pháp tránh (`CVE-2024-27980`):**
  - Ngay cả khi ứng dụng truyền mảng tham số qua `child_process.execFile` với `shell: false`, việc gọi tệp `.bat` hoặc `.cmd` trước đây vẫn vô tình chuyển tham số qua `cmd.exe`, dẫn tới lỗ hổng nổi tiếng **`CVE-2024-27980`** trong Node.js.
  - Từ bản vá bảo mật Node.js (18.20.2, 20.12.2, 21.7.3 và các bản 22+ về sau), runtime chặn mặc định hành vi này bằng cách ném lỗi `EINVAL` khi gọi `.bat` hoặc `.cmd` mà không bật tường minh `shell: true`.
  - Giải pháp an toàn là tránh gọi tệp batch trung gian, ưu tiên thư viện chạy trong cùng tiến trình hoặc gọi trực tiếp tệp thực thi nhị phân `.exe`.

## 3. Kịch bản khai thác

- **Điều kiện xảy ra:**
  - Endpoint cục bộ của `DocShare` tại `http://127.0.0.1:3000` tiếp nhận tên tệp từ request rồi chuyển cho `Thumbnail Worker` thực thi bằng chuỗi lệnh qua shell hoặc truyền mảng `argv` nhưng thiếu dấu `--` và thiếu kiểm tra allowlist.
- **So sánh trực tiếp tiến trình thực thi trên một request gửi tới `http://127.0.0.1:3000`:**

```http
POST /api/thumbnails/render HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json

{"fileName": "report.pdf; echo unexpected-exec"}
```

```text
# 1. Đường lỗi qua exec() -> /bin/sh -c nhận 1 chuỗi phẳng và tách thành 2 lệnh độc lập:
/bin/sh -c "pdftoppm -png -singlefile uploads/report.pdf; echo unexpected-exec previews/..."
  Lệnh A: pdftoppm -png -singlefile uploads/report.pdf
  Lệnh B: echo unexpected-exec previews/...   <-- Lệnh thứ hai chạy ngoài ý muốn!

# 2. Đường an toàn qua execFile() với shell: false + dấu "--" + allowlist:
Bước 1 (Allowlist UUID): "report.pdf; echo unexpected-exec" bị từ chối ngay (HTTP 400).
Bước 2 (Ngay cả nếu đi qua execve): argv = ["pdftoppm", "-png", "-singlefile", "--", "uploads/report.pdf; echo unexpected-exec", "previews/..."]
  Nhân OS tìm đúng 1 tệp có tên nghĩa đen chứa dấu ";" -> báo ENOENT, tuyệt đối không sinh lệnh thứ hai.
```

- **Phân tích hai luồng lỗi ở mức kiến trúc:**
  1. **Luồng tiêm lệnh qua trình shell:**
     - Dữ liệu người dùng chứa toán tử điều khiển hoặc cú pháp thay thế lệnh được ghép thẳng vào chuỗi lệnh của `exec()`.
     - Trình `/bin/sh -c` diễn giải phần dữ liệu đó thành câu lệnh thứ hai và thực thi trực tiếp dưới quyền tài khoản chạy `Thumbnail Worker`.
  2. **Luồng tiêm tham số trên ứng dụng đã tắt shell:**
     - Worker đã chuyển sang `execFile` với `shell: false` nhưng truyền tên tệp ngay sau tên binary mà không có `--`.
     - Khi tên tệp bắt đầu bằng dấu gạch ngang, bộ phân tích tham số của tiện ích đích diễn giải chuỗi đó thành tùy chọn dòng lệnh thay vì tên tệp nguồn.
- **Vì sao kiểm tra bằng danh sách đen không đủ:**
  - Bộ lọc chỉ chặn `;` và `|` vẫn để lọt các toán tử tách lệnh khác, ký tự xuống dòng hoặc cờ tùy chọn bắt đầu bằng `-`, nên chỉ việc loại bỏ shell kết hợp allowlist chặt mới giải quyết được gốc rễ.

## 4. Code chứa lỗ hổng

- **Ví dụ minh họa trên DocShare (Node.js ESM):**

```javascript
import { exec } from "node:child_process";
import { promisify } from "node:util";

const execAsync = promisify(exec);

// Lỗi 1 (Blocklist sơ sài): Chỉ lọc hai ký tự, bỏ sót nhiều toán tử shell khác và cờ tùy chọn
function hasBlockedToken(fileName) {
  return fileName.includes(";") || fileName.includes("|");
}

export async function renderThumbnailInsecure(fileName) {
  if (typeof fileName !== "string" || hasBlockedToken(fileName)) {
    throw new Error("Invalid file name");
  }

  // Lỗi 2 (Command Injection): Ghép chuỗi trực tiếp vào exec() nên runtime khởi chạy trình shell
  const command = `pdftoppm -png -singlefile uploads/${fileName} previews/${fileName}`;
  const { stdout } = await execAsync(command);
  return stdout;
}
```

- **Giải thích điểm gây lỗi:**
  - Hàm `hasBlockedToken` áp dụng blocklist không đầy đủ, không kiểm soát ký tự xuống dòng, cú pháp thay thế lệnh, ký tự chuyển hướng hay đường dẫn tương đối.
  - Lời gọi `execAsync(command)` chuyển toàn bộ chuỗi ghép sang `/bin/sh -c`, phá vỡ ranh giới giữa lệnh cố định và dữ liệu đầu vào.

## 5. Code đã vá

- **Ưu tiên hàng đầu ở mức kiến trúc:**
  - Bất cứ khi nào có thể, hãy thay thế việc gọi tiến trình hệ điều hành bằng thư viện chạy trực tiếp trong bộ nhớ ứng dụng *(ví dụ `sharp` cho xử lý ảnh, `zlib` cho nén tệp hoặc API tệp tin chuẩn)* để triệt tiêu hoàn toàn bề mặt tấn công tiến trình con.
- **Phiên bản an toàn trên Node.js ESM (khi bắt buộc gọi binary ngoài):**

```javascript
import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

// Vá 1 (Allowlist chặt): Chỉ chấp nhận định danh UUID v4 kèm đuôi .pdf do server sinh ra
const UUID_PDF_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.pdf$/;

export function buildSafeThumbnailCommand(fileName, uploadDir, previewDir) {
  if (typeof fileName !== "string" || !UUID_PDF_PATTERN.test(fileName)) {
    throw new Error("Invalid document identifier");
  }

  // Vá 2 (Ràng buộc thư mục gốc): Chuẩn hóa đường dẫn để ngăn thoát ra ngoài thư mục cho phép
  const resolvedUploadDir = path.resolve(uploadDir);
  const resolvedPreviewDir = path.resolve(previewDir);
  const inputPath = path.resolve(resolvedUploadDir, fileName);
  const outputPrefix = path.resolve(resolvedPreviewDir, path.basename(fileName, ".pdf"));

  if (!inputPath.startsWith(`${resolvedUploadDir}${path.sep}`)) {
    throw new Error("Path outside upload directory");
  }
  if (!outputPrefix.startsWith(`${resolvedPreviewDir}${path.sep}`)) {
    throw new Error("Path outside preview directory");
  }

  // Vá 3 (Mảng argv + Option Terminator): Tắt shell tường minh, đặt "--" trước đường dẫn và giới hạn tài nguyên
  return {
    binary: "pdftoppm",
    args: ["-png", "-singlefile", "--", inputPath, outputPrefix],
    options: {
      shell: false,
      timeout: 10_000,
      maxBuffer: 1024 * 1024
    }
  };
}

export async function renderThumbnailSafe(
  fileName,
  uploadDir,
  previewDir,
  runner = execFileAsync
) {
  const { binary, args, options } = buildSafeThumbnailCommand(fileName, uploadDir, previewDir);
  await runner(binary, args, options);
  return `${path.basename(fileName, ".pdf")}.png`;
}
```

- **Đối chiếu chuẩn vá trên Python:**

```python
import subprocess

subprocess.run(
    ["pdftoppm", "-png", "-singlefile", "--", safe_input_path, safe_output_prefix],
    shell=False,
    check=True,
    timeout=10,
)
```

- **Đối chiếu chuẩn vá trên Java:**

```java
ProcessBuilder pb = new ProcessBuilder(
    "pdftoppm", "-png", "-singlefile", "--", safeInputPath, safeOutputPrefix
);
Process process = pb.start();
```

- **Đối chiếu chuẩn vá trên Go:**

```go
cmd := exec.CommandContext(
    ctx, "pdftoppm", "-png", "-singlefile", "--", safeInputPath, safeOutputPrefix,
)
err := cmd.Run()
```

- **Giải thích thay đổi:**
  - `UUID_PDF_PATTERN` bảo đảm chỉ chuỗi định danh hợp lệ mới đi qua tầng xác thực, loại trừ cả metacharacter lẫn chuỗi bắt đầu bằng dấu `-`.
  - Việc dùng mảng `argv` kèm `shell: false` và dấu `--` loại bỏ hoàn toàn bước thông dịch của shell cùng rủi ro `CWE-88`, đồng thời `timeout` và `maxBuffer` hạn chế nguy cơ treo tiến trình hoặc cạn bộ nhớ.

## 6. Kiểm chứng bản vá

- **Unit test bảo mật tự chứa (`node:test`):**

```javascript
import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";

const UUID_PDF_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.pdf$/;

function buildSafeThumbnailCommand(fileName, uploadDir, previewDir) {
  if (typeof fileName !== "string" || !UUID_PDF_PATTERN.test(fileName)) {
    throw new Error("Invalid document identifier");
  }
  const resolvedUploadDir = path.resolve(uploadDir);
  const resolvedPreviewDir = path.resolve(previewDir);
  const inputPath = path.resolve(resolvedUploadDir, fileName);
  const outputPrefix = path.resolve(resolvedPreviewDir, path.basename(fileName, ".pdf"));

  if (!inputPath.startsWith(`${resolvedUploadDir}${path.sep}`)) {
    throw new Error("Path outside upload directory");
  }
  if (!outputPrefix.startsWith(`${resolvedPreviewDir}${path.sep}`)) {
    throw new Error("Path outside preview directory");
  }

  return {
    binary: "pdftoppm",
    args: ["-png", "-singlefile", "--", inputPath, outputPrefix],
    options: { shell: false, timeout: 10_000, maxBuffer: 1024 * 1024 }
  };
}

async function renderThumbnailSafe(fileName, uploadDir, previewDir, runner) {
  const { binary, args, options } = buildSafeThumbnailCommand(fileName, uploadDir, previewDir);
  await runner(binary, args, options);
  return `${path.basename(fileName, ".pdf")}.png`;
}

describe("Thumbnail Worker command defense", () => {
  const uploadDir = "/srv/docshare/uploads";
  const previewDir = "/srv/docshare/previews";

  it("chấp nhận tệp UUID hợp lệ và gọi runner với shell tắt cùng dấu kết thúc tùy chọn", async () => {
    const calls = [];
    const mockRunner = async (binary, args, options) => {
      calls.push({ binary, args, options });
    };

    const validName = "550e8400-e29b-41d4-a716-446655440000.pdf";
    const output = await renderThumbnailSafe(validName, uploadDir, previewDir, mockRunner);

    assert.equal(output, "550e8400-e29b-41d4-a716-446655440000.png");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].binary, "pdftoppm");
    assert.equal(calls[0].options.shell, false);
    assert.equal(calls[0].args[2], "--");
    assert.equal(calls[0].args[3], path.resolve(uploadDir, validName));
  });

  it("từ chối đầu vào không khớp allowlist bao gồm ký tự điều khiển và cờ bắt đầu bằng dấu gạch ngang", async () => {
    const mockRunner = async () => {
      throw new Error("Runner must not be invoked");
    };

    const invalidInputs = [
      "doc;extra.pdf",
      "-f.pdf",
      "nested/doc.pdf",
      "multiline\nline2.pdf",
      "invalid-name.pdf"
    ];

    for (const sample of invalidInputs) {
      await assert.rejects(
        () => renderThumbnailSafe(sample, uploadDir, previewDir, mockRunner),
        /Invalid document identifier/
      );
    }
  });
});
```

- **Ý nghĩa hồi quy:**
  - Bộ test chạy tự động trên CI bảo đảm mọi đầu vào ngoài định dạng UUID bị từ chối trước khi sinh tiến trình, đồng thời xác nhận lời gọi hợp lệ luôn duy trì `shell: false` cùng dấu `--`.

## 7. Phòng thủ đa lớp

- **Tầng Code:**
  - Ưu tiên thư viện xử lý trong tiến trình. Khi bắt buộc gọi chương trình ngoài, truyền mảng `argv` với `shell: false`, chèn dấu `--`, kiểm tra allowlist chặt ở phía server và cấu hình `timeout` cùng `maxBuffer`.
- **Tầng Edge:**
  - Áp đặt giới hạn kích thước tệp, kiểm tra schema request ở API Gateway và thiết lập rate limit nhằm hạn chế lạm dụng tài nguyên xử lý nền.
- **Tầng Hạ tầng:**
  - Cô lập `Thumbnail Worker` trong container chuyên biệt chạy bằng tài khoản non-root, gắn hệ thống tệp gốc ở chế độ chỉ đọc (`read-only`), gỡ bỏ toàn bộ Linux capabilities không cần thiết và chặn kết nối mạng ra dịch vụ nội bộ.
- **Tầng CI/CD:**
  - Tích hợp công cụ phân tích tĩnh (SAST) để cảnh báo mọi lời gọi sinh shell hoặc bật tùy chọn `shell: true` trên Pull Request, kết hợp chạy tự động unit test bảo mật trước khi hợp nhất mã nguồn.

## 8. Checklist kiểm tra

- Đối chiếu trực tiếp theo `OWASP ASVS v5.0.0` (`V1`, `V2`, `V15`), `OWASP WSTG v4.2` (`WSTG-v42-INPV-12`) cùng `OWASP Top 10:2025` (`A05:2025`):
  - Đánh giá thay thế hoàn toàn lời gọi tiến trình hệ điều hành bằng thư viện chuẩn chạy trong bộ nhớ trước khi chọn gọi binary ngoài.
  - Xác nhận mọi lệnh gọi chương trình ngoài đều dùng mảng `argv` với `shell: false`, không bao giờ ghép chuỗi truyền vào `/bin/sh -c` hay `cmd.exe` (`v5.0.0-1.2.5` `L1`, `CWE-78`).
  - Xác thực đầu vào bằng positive allowlist tại tầng dịch vụ tin cậy phía server thay vì dùng danh sách chặn ký tự (`v5.0.0-2.2.1` `L1`, `v5.0.0-2.2.2` `L1`).
  - Chèn dấu kết thúc tùy chọn `--` *(hoặc cờ tương đương của công cụ)* trước toàn bộ tham số vị trí để chặn `CWE-88`.
  - Tránh gọi tệp batch `.bat`/`.cmd` trên Windows (`CVE-2024-27980`) và đặt giới hạn `timeout` cùng `maxBuffer` cho mọi tiến trình con.
  - Tài liệu hóa rõ các thành phần gọi tiến trình ngoài là chức năng rủi ro cao (`v5.0.0-15.1.5` `L3`) và cô lập chúng trong container non-root, hệ thống tệp chỉ đọc, giảm capabilities và tách mạng nội bộ (`v5.0.0-15.2.5` `L3`).

## 9. Bài tập thực hành

> [!NOTE]
> Toàn bộ bài thực hành dưới đây được thiết kế mới hoàn toàn để củng cố kiến thức (độc lập với các file `assignment.html` gốc). Chỉ thực thi lệnh kiểm thử trên `127.0.0.1`, `localhost` hoặc dữ liệu giả lập cục bộ.

### 9.1 Bài tập 1: Rà soát luồng gọi tiến trình trên Thumbnail Worker

- **Mục tiêu:**
  - Biết cách loại bỏ hoàn toàn trình shell và ngăn chặn tiêm tham số tùy chọn trên hàm chuyển đổi tài liệu của `DocShare`.
- **Bối cảnh dữ liệu:**
  - Một hàm worker hiện nối trực tiếp tên tệp người dùng vào chuỗi lệnh gọi `pdftoppm` mà không kiểm tra định dạng UUID và không đặt dấu kết thúc tùy chọn.
- **Yêu cầu thực hiện:**
  1. Chỉ ra sự khác biệt giữa việc truyền chuỗi lệnh qua shell với việc truyền mảng `argv` trực tiếp cho nhân hệ điều hành.
  2. Viết lại luồng gọi tiến trình bằng `execFile` với `shell: false`, dấu `--`, allowlist UUID phía server và xây dựng unit test xác nhận cả nhánh hợp lệ lẫn nhánh từ chối.
- **Tiêu chí tự kiểm chứng:**
  - Bộ test xác nhận định danh UUID hợp lệ đi qua đúng cấu trúc tham số và mọi chuỗi chứa ký tự ngoài allowlist hoặc bắt đầu bằng dấu `-` đều bị từ chối trước khi gọi tiến trình con.

<details>
<summary>Gợi ý lời giải</summary>

- **Cơ chế bảo vệ cốt lõi:**
  - Chuyển sang `execFile` kèm `{ shell: false }` loại bỏ hoàn toàn bước phân tích chuỗi của `/bin/sh -c`, còn dấu `--` ngăn `pdftoppm` hiểu nhầm tên tệp bắt đầu bằng `-` thành cờ tùy chọn (`CWE-88`).

```javascript
import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";

const UUID_PDF = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.pdf$/;

function preparePdftoppmCall(fileName, baseDir) {
  if (typeof fileName !== "string" || !UUID_PDF.test(fileName)) {
    throw new TypeError("Invalid UUID document name");
  }
  const root = path.resolve(baseDir);
  const full = path.resolve(root, fileName);
  if (!full.startsWith(`${root}${path.sep}`)) {
    throw new Error("Path escapes base directory");
  }
  return {
    binary: "pdftoppm",
    args: ["-png", "-singlefile", "--", full, path.resolve(root, "out")],
    options: { shell: false, timeout: 10_000, maxBuffer: 1024 * 1024 },
  };
}

describe("preparePdftoppmCall", () => {
  it("tạo tham số an toàn cho UUID hợp lệ và chặn chuỗi sai chuẩn", () => {
    const ok = preparePdftoppmCall("550e8400-e29b-41d4-a716-446655440000.pdf", "/srv/uploads");
    assert.equal(ok.options.shell, false);
    assert.equal(ok.args[2], "--");
    assert.throws(() => preparePdftoppmCall("-bad.pdf", "/srv/uploads"), TypeError);
    assert.throws(() => preparePdftoppmCall("a;b.pdf", "/srv/uploads"), TypeError);
  });
});
```

</details>

### 9.2 Bài tập 2: Chuyển đổi thao tác nén thư mục đa ngôn ngữ

- **Mục tiêu:**
  - Nhận diện hạn chế kiến trúc của blocklist và áp dụng đúng API gọi tiến trình không qua shell trên Python cùng Go.
- **Bối cảnh dữ liệu:**
  - Một tác vụ sao lưu tệp trên `DocShare` dùng `subprocess.run` với `shell=True` kèm bộ lọc chặn thủ công một số ký tự đặc biệt trước khi gọi `tar`.
- **Yêu cầu thực hiện:**
  1. Giải thích lý do danh sách chặn ký tự không thể ngăn triệt để cú pháp shell mở rộng cũng như lỗi tiêm cờ tùy chọn của tiện ích lưu trữ.
  2. Mô tả cách viết lại lệnh gọi `tar` không dùng shell trên Python và Go, kết hợp dấu `--` và xác thực tên thư mục theo allowlist.
- **Tiêu chí tự kiểm chứng:**
  - Bản thiết kế trên cả hai ngôn ngữ đều tách rời tên chương trình khỏi mảng tham số, không dùng trình thông dịch trung gian và loại trừ khả năng tên thư mục bị hiểu nhầm thành cờ cấu hình.

<details>
<summary>Gợi ý lời giải</summary>

- **Bản vá trên Python (dùng `subprocess.run` với danh sách tham số, `shell=False` cùng allowlist):**

```python
import re
import subprocess

FOLDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,39}$")

def archive_folder_safe(folder_name: str, archive_path: str) -> None:
    if not FOLDER_RE.fullmatch(folder_name):
        raise ValueError("Invalid folder name")
    subprocess.run(
        ["tar", "-czf", archive_path, "--", folder_name],
        shell=False,
        check=True,
        timeout=30,
    )
```

- **Bản vá trên Go (dùng `exec.CommandContext` truyền mảng tham số kèm `--`):**

```go
var folderRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,39}$`)

func archiveFolderSafe(ctx context.Context, folderName, archivePath string) error {
    if !folderRe.MatchString(folderName) {
        return errors.New("invalid folder name")
    }
    cmd := exec.CommandContext(ctx, "tar", "-czf", archivePath, "--", folderName)
    return cmd.Run()
}
```

</details>

### 9.3 Bài tập 3: Thiết kế kiến trúc cô lập trong sandbox

- **Mục tiêu:**
  - Vận dụng nguyên tắc cô lập tiến trình xử lý tệp và giảm thiểu quyền hệ thống trong cấu trúc môi trường thực hành cục bộ `labs/week01-docshare-cmdi/`.
- **Bối cảnh dữ liệu:**
  - Đội ngũ kỹ thuật muốn dựng một sandbox cục bộ chạy song song phiên bản chứa lỗi cấu trúc và phiên bản đã khắc phục của `Thumbnail Worker` để đối chiếu hành vi bảo mật an toàn.
- **Yêu cầu thực hiện:**
  1. Xác định các ràng buộc cô lập mạng và quyền hệ thống bắt buộc cho môi trường container cục bộ (gắn cổng `127.0.0.1`, tài khoản non-root, hệ thống tệp gốc chỉ đọc, giảm Linux capabilities).
  2. Nêu nguyên tắc kết hợp kiểm tra tĩnh trong CI/CD để phát hiện sớm các hàm khởi chạy shell trên phiên bản lỗi và xác nhận sạch cảnh báo trên phiên bản đã vá.
- **Tiêu chí tự kiểm chứng:**
  - Đặc tả kiến trúc bảo đảm dịch vụ không mở cổng ra mạng ngoài, tách biệt hai phiên bản đối chiếu và áp dụng phòng thủ đa lớp từ mã nguồn tới hạ tầng chạy container.

<details>
<summary>Gợi ý lời giải</summary>

- **1. Đặc tả dịch vụ cô lập trong `labs/week01-docshare-cmdi/docker-compose.yml`:**

```yaml
services:
  worker-fixed:
    build: ./app-fixed
    ports:
      - "127.0.0.1:3042:3000"
    user: "10001:10001"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp:noexec,nosuid,size=64m
```

- **2. Luật `Semgrep` chạy trên CI để chặn các lệnh gọi shell (`CWE-78`):**

```yaml
rules:
  - id: docshare-no-child-process-shell
    languages: [javascript, typescript]
    severity: ERROR
    message: "Không dùng exec() hoặc tùy chọn shell: true. Hãy chuyển sang execFile() với mảng argv."
    metadata:
      cwe: "CWE-78: OS Command Injection"
      owasp: "A05:2025 - Injection"
      asvs: "v5.0.0-1.2.5"
    pattern-either:
      - pattern: exec(...)
      - pattern: execSync(...)
      - pattern: 'execFile($BIN, $ARGS, { ..., shell: true, ... })'
      - pattern: 'spawn($BIN, $ARGS, { ..., shell: true, ... })'
```

</details>

### Tài liệu tham khảo

- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [PortSwigger Web Security Academy: OS Command Injection](https://portswigger.net/web-security/os-command-injection)
- [OWASP Top 10:2025 A05 Injection](https://owasp.org/Top10/2025/A05_2025-Injection/)
- [OWASP ASVS v5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0)
