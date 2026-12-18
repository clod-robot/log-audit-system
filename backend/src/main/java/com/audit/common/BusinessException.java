package com.audit.common;

/**
 * 业务异常：携带对外返回码，由 {@link GlobalExceptionHandler} 统一转换为 Result。
 * <p>与 IllegalArgumentException 区分开，避免所有参数错误都被当成 400。</p>
 */
public class BusinessException extends RuntimeException {

    private final int code;

    public BusinessException(int code, String message) {
        super(message);
        this.code = code;
    }

    public int getCode() {
        return code;
    }
}
