package com.audit.report;

/**
 * 服务端 PDF 所需的中文字体不可用。
 * 由控制器转换为 503 + 可读提示，前端引导用户改用浏览器打印。
 */
public class PdfFontUnavailableException extends RuntimeException {

    public PdfFontUnavailableException(String message) {
        super(message);
    }
}
