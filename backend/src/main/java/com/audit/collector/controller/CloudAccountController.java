package com.audit.collector.controller;

import com.audit.collector.cloud.CloudAccountService;
import com.audit.collector.cloud.CloudClientFactory;
import com.audit.collector.cloud.CloudProductCatalog;
import com.audit.collector.cloud.CloudProviderClient;
import com.audit.collector.entity.CloudAccount;
import com.audit.collector.entity.CloudResource;
import com.audit.collector.mapper.CloudAccountMapper;
import com.audit.collector.mapper.CloudResourceMapper;
import com.audit.common.PageResult;
import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 云账号与云资源管理（跨账号、跨区域）。
 */
@Tag(name = "云账号", description = "云平台账号与资源汇总")
@RestController
@RequestMapping("/cloud")
@RequiredArgsConstructor
public class CloudAccountController {

    private static final long MAX_PAGE_SIZE = 200;

    private final CloudAccountService accountService;
    private final CloudClientFactory clientFactory;
    private final CloudResourceMapper resourceMapper;
    private final CloudAccountMapper accountMapper;

    @Operation(summary = "云账号列表（密钥脱敏）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/accounts")
    public Result<List<CloudAccount>> accounts() {
        return Result.ok(accountService.listMasked());
    }

    @Operation(summary = "保存云账号")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/accounts/save")
    public Result<CloudAccount> save(@RequestBody CloudAccount account) {
        String error = validate(account);
        if (error != null) {
            return Result.fail(400, error);
        }
        try {
            return Result.ok(accountService.save(account));
        } catch (Exception e) {
            return Result.fail(500, e.getMessage());
        }
    }

    @Operation(summary = "删除云账号")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @DeleteMapping("/accounts/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        accountMapper.deleteById(id);
        return Result.ok();
    }

    @Operation(summary = "云厂商与默认区域")
    @GetMapping("/providers")
    public Result<List<Map<String, Object>>> providers() {
        CloudAccount probe = new CloudAccount();
        probe.setRegionScope("ALL");
        List<Map<String, Object>> list = new ArrayList<>();
        for (Map.Entry<String, CloudProviderClient> e : clientFactory.all().entrySet()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("provider", e.getKey());
            m.put("defaultRegions", e.getValue().regions(probe));
            list.add(m);
        }
        return Result.ok(list);
    }

    @Operation(summary = "云产品目录")
    @GetMapping("/products")
    public Result<List<Map<String, Object>>> products() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (CloudProductCatalog.Product p : CloudProductCatalog.all()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", p.code());
            m.put("name", p.name());
            m.put("category", p.category());
            m.put("logService", p.logService());
            m.put("providers", p.specs().keySet());
            list.add(m);
        }
        return Result.ok(list);
    }

    @Operation(summary = "云资源分页")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/resources/page")
    public Result<PageResult<CloudResource>> resources(@RequestParam(defaultValue = "1") long page,
                                                       @RequestParam(defaultValue = "20") long size,
                                                       @RequestParam(required = false) Long cloudAccountId,
                                                       @RequestParam(required = false) String productCode,
                                                       @RequestParam(required = false) Integer collectStatus) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String product = productCode == null || productCode.isBlank() ? null : productCode;
        long total = resourceMapper.countSearch(cloudAccountId, product, collectStatus);
        List<CloudResource> records = total == 0
                ? List.of()
                : resourceMapper.searchPage(cloudAccountId, product, collectStatus, offset, safeSize);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    private String validate(CloudAccount account) {
        if (account.getAccountName() == null || account.getAccountName().isBlank()) {
            return "账号名称不能为空";
        }
        if (clientFactory.get(account.getProvider()) == null) {
            return "不支持的云厂商";
        }
        if (account.getId() == null && (account.getAccessKeyId() == null || account.getAccessKeyId().isBlank())) {
            return "AccessKeyId 不能为空";
        }
        if (account.getAccessKeyId() != null && account.getAccessKeyId().length() > 128) {
            return "AccessKeyId 过长";
        }
        return null;
    }
}
