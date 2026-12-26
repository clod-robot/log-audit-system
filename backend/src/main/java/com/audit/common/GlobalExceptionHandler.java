package com.audit.common;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.BindException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * 全局异常处理（修复 P0-7：原工程无统一异常出口，异常会以 Spring 默认错误页/空响应返回）。
 * <p>
 * 统一转换为 {@link Result}，HTTP 状态保持 200（与既有控制器一致，前端以 body.code 判断）；
 * 仅 500 记录服务端堆栈，响应体绝不回显堆栈、SQL 或内部类名。
 */
@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    /** 业务异常：使用其自带返回码；BUG-13 响应同时设置真实 HTTP 状态码（4xx/5xx） */
    @ExceptionHandler(BusinessException.class)
    public ResponseEntity<Result<Void>> handleBusiness(BusinessException e) {
        int code = e.getCode();
        int httpStatus = (code >= 400 && code <= 599) ? code : 200;
        return ResponseEntity.status(httpStatus).body(Result.fail(code, e.getMessage()));
    }

    /** 参数校验/绑定/报文解析类错误统一 400 */
    @ExceptionHandler({
            MethodArgumentNotValidException.class,
            BindException.class,
            ConstraintViolationException.class,
            HttpMessageNotReadableException.class,
            MissingServletRequestParameterException.class,
            ServletRequestBindingException.class,
            MethodArgumentTypeMismatchException.class,
            IllegalArgumentException.class
    })
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Result<Void> handleBadRequest(Exception e) {
        String message = e instanceof IllegalArgumentException && e.getMessage() != null
                && !e.getMessage().isBlank() ? e.getMessage() : "请求参数不合法";
        return Result.fail(400, message);
    }

    /**
     * 认证失败：HTTP 状态必须为 401。
     * <p>修复：原实现统一返回 200 + body.code=401，导致网关/WAF/监控看不到认证失败，
     * 越权探测在访问日志里表现为正常请求，审计链缺失关键信号。
     * 响应体结构保持不变，前端既有的 body.code 判断仍然有效。
     */
    @ExceptionHandler(AuthenticationException.class)
    @ResponseStatus(HttpStatus.UNAUTHORIZED)
    public Result<Void> handleUnauthenticated(AuthenticationException e) {
        return Result.fail(401, "未认证或登录已过期");
    }

    /** 越权访问：HTTP 状态必须为 403，与 SecurityConfig 的 accessDeniedHandler 口径一致 */
    @ExceptionHandler(AccessDeniedException.class)
    @ResponseStatus(HttpStatus.FORBIDDEN)
    public Result<Void> handleForbidden(AccessDeniedException e) {
        return Result.fail(403, "无权访问");
    }

    @ExceptionHandler({NoResourceFoundException.class, NoHandlerFoundException.class})
    @ResponseStatus(HttpStatus.NOT_FOUND)
    public Result<Void> handleNotFound(Exception e) {
        return Result.fail(404, "接口不存在");
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    @ResponseStatus(HttpStatus.METHOD_NOT_ALLOWED)
    public Result<Void> handleMethodNotAllowed(HttpRequestMethodNotSupportedException e) {
        return Result.fail(405, "请求方法不支持");
    }

    /** 兜底：记录堆栈到服务端日志，对外只给通用提示 */
    @ExceptionHandler(Exception.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public Result<Void> handleUnexpected(Exception e, HttpServletRequest request) {
        log.error("未处理异常 uri={}: {}", request == null ? "-" : request.getRequestURI(), e.getMessage(), e);
        return Result.fail(500, "系统繁忙，请稍后重试");
    }
}
