package com.audit.normalizer.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * 【字典模式】200+ 细粒度日志维度字典
 *
 * <p>不同厂商/协议对同一语义字段的命名差异极大（src_ip / srcip / sip / 源IP），
 * 本字典把别名统一收敛到规范维度名，并提供维度类别与值类型，供范式化引擎与后续分析使用。</p>
 *
 * <p>线程安全：静态初始化后只读，可被解析线程池并发访问。</p>
 */
public final class DimensionDictionary {

    /** 维度定义：规范名、类别、值类型、别名 */
    public record Dimension(String name, String category, String type, List<String> aliases) {
    }

    private static final Map<String, Dimension> BY_NAME = new HashMap<>(640);
    private static final Map<String, String> ALIAS_INDEX = new HashMap<>(1600);
    private static final List<Dimension> ALL = new ArrayList<>(300);

    private DimensionDictionary() {
    }

    static {
        // ================= 网络层 =================
        reg("网络", "ip", "source_ip", "src", "srcip", "srcipaddr", "src_ip", "sip", "cip", "clientip", "sourceaddress", "sourceip", "源ip", "源地址", "客户端ip");
        reg("网络", "ip", "dest_ip", "dst", "dstip", "destip", "dst_ip", "dip", "destinationaddress", "destinationip", "目的ip", "目的地址", "服务端ip");
        reg("网络", "port", "source_port", "srcport", "sport", "spt", "源端口", "客户端端口");
        reg("网络", "port", "dest_port", "dstport", "dport", "dpt", "目的端口", "服务端端口");
        reg("网络", "mac", "source_mac", "srcmac", "smac", "源mac");
        reg("网络", "mac", "dest_mac", "dstmac", "dmac", "目的mac");
        reg("网络", "protocol", "protocol", "proto", "协议");
        reg("网络", "protocol", "transport", "transportprotocol", "传输协议");
        reg("网络", "enum", "direction", "trafficdirection", "流向");
        reg("网络", "string", "source_zone", "srczone", "源安全域");
        reg("网络", "string", "dest_zone", "dstzone", "目的安全域");
        reg("网络", "string", "source_interface", "srcinterface", "in", "ingressinterface", "入接口");
        reg("网络", "string", "dest_interface", "dstinterface", "out", "egressinterface", "出接口");
        reg("网络", "string", "source_country", "srccountry", "sourcecountry", "源国家");
        reg("网络", "string", "dest_country", "dstcountry", "destcountry", "目的国家");
        reg("网络", "string", "source_city", "srccity", "源城市");
        reg("网络", "string", "dest_city", "dstcity", "目的城市");
        reg("网络", "long", "source_asn", "srcasn", "源asn");
        reg("网络", "long", "dest_asn", "dstasn", "目的asn");
        reg("网络", "float", "source_geo_lat", "srclatitude", "源纬度");
        reg("网络", "float", "source_geo_lon", "srclongitude", "源经度");
        reg("网络", "host", "source_hostname", "srchost", "srchostname", "源主机名");
        reg("网络", "host", "dest_hostname", "dsthost", "dsthostname", "目的主机名");
        reg("网络", "ip", "nat_source_ip", "natsrcip", "translatedsourceip", "转换源ip");
        reg("网络", "ip", "nat_dest_ip", "natdstip", "translateddestip", "转换目的ip");
        reg("网络", "port", "nat_source_port", "natsrcport", "转换源端口");
        reg("网络", "port", "nat_dest_port", "natdstport", "转换目的端口");
        reg("网络", "int", "vlan_id", "vlan", "vlanid", "vlan编号");
        reg("网络", "string", "vrf_name", "vrf", "vrfname", "路由域");
        reg("网络", "int", "ttl", "timetolive", "生存时间");
        reg("网络", "bytes", "packet_length", "packetlength", "pktlen", "报文长度");
        reg("网络", "bytes", "bytes_in", "bytesin", "inbytes", "入流量");
        reg("网络", "bytes", "bytes_out", "bytesout", "outbytes", "出流量");
        reg("网络", "long", "packets_in", "packetsin", "inpackets", "入包数");
        reg("网络", "long", "packets_out", "packetsout", "outpackets", "出包数");
        reg("网络", "string", "flow_id", "flowid", "会话标识");
        reg("网络", "string", "session_id", "sessionid", "会话id");
        reg("网络", "enum", "network_action", "netaction", "trafficaction", "网络动作");

        // ================= 身份与认证 =================
        reg("身份", "user", "user_name", "user", "username", "account", "accountname", "suser", "srcuser", "loginuser", "账号", "用户名", "操作人");
        reg("身份", "string", "user_id", "userid", "uid", "用户id");
        reg("身份", "string", "user_domain", "userdomain", "domain", "用户域");
        reg("身份", "string", "user_display_name", "displayname", "用户显示名");
        reg("身份", "email", "user_email", "useremail", "email", "邮箱");
        reg("身份", "string", "user_department", "department", "dept", "部门");
        reg("身份", "string", "user_role", "userrole", "role", "角色");
        reg("身份", "string", "account_name", "accountname2", "登录账号");
        reg("身份", "user", "target_user_name", "duser", "dstuser", "destuser", "targetuser", "目标账号");
        reg("身份", "string", "target_user_id", "targetuserid", "目标用户id");
        reg("身份", "enum", "auth_method", "authmethod", "authtype", "认证方式");
        reg("身份", "enum", "auth_result", "authresult", "认证结果");
        reg("身份", "enum", "login_type", "logintype", "登录方式");
        reg("身份", "string", "session_key", "sessionkey", "会话密钥");
        reg("身份", "string", "privilege_level", "privilege", "privilegelevel", "权限级别");
        reg("身份", "bool", "admin_flag", "isadmin", "admin", "管理员标识");
        reg("身份", "bool", "mfa_flag", "mfa", "multifactor", "多因素标识");
        reg("身份", "string", "failure_reason", "failreason", "reasoncode", "失败原因");
        reg("身份", "int", "attempt_count", "attempts", "failcount", "尝试次数");
        reg("身份", "string", "login_location", "loginlocation", "登录位置");
        reg("身份", "string", "terminal_type", "terminaltype", "终端类型");
        reg("身份", "string", "client_version", "clientversion", "客户端版本");
        reg("身份", "string", "agent_string", "useragent", "httpuseragent", "浏览器标识");

        // ================= HTTP / Web =================
        reg("Web", "url", "url", "requesturl", "requesturi", "uri", "targeturl", "访问地址");
        reg("Web", "path", "uri_path", "uripath", "path", "requestpath", "访问路径");
        reg("Web", "string", "uri_query", "query", "querystring", "urlquery", "查询串");
        reg("Web", "enum", "http_method", "httpmethod", "method", "请求方法");
        reg("Web", "int", "http_status", "httpstatus", "statuscode", "httpcode", "响应码");
        reg("Web", "string", "http_user_agent", "httpuseragent2", "ua", "用户代理");
        reg("Web", "url", "http_referer", "referer", "referrer", "来源页面");
        reg("Web", "string", "http_host", "httphost", "hostheader", "请求主机");
        reg("Web", "string", "http_version", "httpversion", "协议版本");
        reg("Web", "bytes", "request_body_size", "requestbodysize", "reqsize", "请求体大小");
        reg("Web", "bytes", "response_body_size", "responsebodysize", "respsize", "bytes", "响应体大小");
        reg("Web", "duration", "response_time", "responsetime", "elapsed", "requesttime", "响应耗时");
        reg("Web", "ip", "server_ip", "serverip", "服务端ip");
        reg("Web", "port", "server_port", "serverport", "服务端口");
        reg("Web", "string", "web_server", "webserver", "servertype", "web服务");
        reg("Web", "string", "app_name", "appname", "application", "app", "应用名称");
        reg("Web", "string", "api_endpoint", "apiendpoint", "api", "接口路径");
        reg("Web", "string", "api_version", "apiversion", "接口版本");
        reg("Web", "string", "request_id", "requestid", "reqid", "请求id");
        reg("Web", "string", "trace_id", "traceid", "链路id");
        reg("Web", "string", "span_id", "spanid", "跨度id");
        reg("Web", "string", "cookie", "cookies", "会话cookie");
        reg("Web", "string", "content_type", "contenttype", "内容类型");
        reg("Web", "string", "response_code", "responsecode", "返回码");
        reg("Web", "string", "error_code", "errorcode", "errcode", "错误码");
        reg("Web", "string", "error_message", "errormessage", "errmsg", "错误信息");

        // ================= DNS =================
        reg("DNS", "domain", "dns_query", "dnsquery", "queryname", "qname", "查询域名");
        reg("DNS", "enum", "dns_query_type", "dnsquerytype", "qtype", "查询类型");
        reg("DNS", "string", "dns_answer", "dnsanswer", "answer", "解析结果");
        reg("DNS", "string", "dns_rcode", "dnsrcode", "rcode", "响应码");
        reg("DNS", "ip", "dns_server_ip", "dnsserverip", "dnsserver", "dns服务器");
        reg("DNS", "duration", "dns_response_time", "dnsresponsetime", "dns耗时");
        reg("DNS", "domain", "domain_name", "domainname", "hostname2", "域名");
        reg("DNS", "string", "subdomain", "subdomainname", "子域名");
        reg("DNS", "string", "tld", "topleveldomain", "顶级域");

        // ================= TLS / 证书 =================
        reg("TLS", "string", "tls_version", "tlsversion", "sslvversion", "tls版本");
        reg("TLS", "string", "tls_cipher", "tlscipher", "cipher", "加密套件");
        reg("TLS", "domain", "tls_sni", "sni", "servername", "服务名指示");
        reg("TLS", "string", "cert_subject", "certsubject", "证书主题");
        reg("TLS", "string", "cert_issuer", "certissuer", "证书颁发者");
        reg("TLS", "string", "cert_serial", "certserial", "证书序列号");
        reg("TLS", "hash", "cert_fingerprint", "certfingerprint", "证书指纹");
        reg("TLS", "enum", "tls_action", "tlsaction", "证书动作");

        // ================= 文件 =================
        reg("文件", "path", "file_path", "filepath", "filename2", "文件路径");
        reg("文件", "string", "file_name", "filename", "fname", "文件名");
        reg("文件", "bytes", "file_size", "filesize", "fsize", "文件大小");
        reg("文件", "string", "file_type", "filetype", "mimetype", "文件类型");
        reg("文件", "hash", "file_md5", "filemd5", "md5", "文件md5");
        reg("文件", "hash", "file_sha1", "filesha1", "sha1", "文件sha1");
        reg("文件", "hash", "file_sha256", "filesha256", "sha256", "文件sha256");
        reg("文件", "string", "file_owner", "fileowner", "owner", "文件属主");
        reg("文件", "string", "file_permission", "filepermission", "permission", "文件权限");
        reg("文件", "enum", "file_operation", "fileoperation", "fileaction", "文件操作");
        reg("文件", "string", "file_extension", "fileext", "extension", "文件扩展名");
        reg("文件", "int", "file_count", "filecount", "文件数量");
        reg("文件", "string", "file_version", "fileversion", "文件版本");
        reg("文件", "path", "target_file_path", "targetfilepath", "目标文件路径");
        reg("文件", "path", "source_file_path", "sourcefilepath", "源文件路径");
        reg("文件", "enum", "file_access_result", "fileaccessresult", "文件访问结果");

        // ================= 进程 / 终端 =================
        reg("终端", "string", "process_name", "processname", "proc", "process", "进程名");
        reg("终端", "int", "process_id", "processid", "pid", "进程id");
        reg("终端", "string", "parent_process_name", "parentprocessname", "ppname", "父进程名");
        reg("终端", "int", "parent_process_id", "parentprocessid", "ppid", "父进程id");
        reg("终端", "path", "process_path", "processpath", "image", "进程路径");
        reg("终端", "string", "command_line", "commandline", "cmdline", "command", "命令行");
        reg("终端", "string", "command_args", "commandargs", "args", "命令参数");
        reg("终端", "hash", "executable_hash", "executablehash", "imphash", "可执行文件哈希");
        reg("终端", "string", "process_user", "processuser", "进程用户");
        reg("终端", "enum", "process_action", "processaction", "进程动作");
        reg("终端", "string", "service_name", "servicename", "服务名");
        reg("终端", "enum", "service_status", "servicestatus", "服务状态");
        reg("终端", "string", "os_name", "osname", "operatingsystem", "操作系统");
        reg("终端", "string", "os_version", "osversion", "系统版本");
        reg("终端", "string", "os_type", "ostype", "系统类型");
        reg("终端", "ip", "host_ip", "hostip", "主机ip");
        reg("终端", "host", "host_name", "hostname", "host", "主机名");
        reg("终端", "string", "host_os", "hostos", "主机系统");
        reg("终端", "string", "device_name", "devicename", "设备名称");
        reg("终端", "string", "device_type", "devicetype", "设备类型");
        reg("终端", "string", "device_model", "devicemodel", "model", "设备型号");
        reg("终端", "string", "device_vendor", "devicevendor", "manufacturer", "设备厂商");
        reg("终端", "string", "agent_id", "agentid", "代理id");
        reg("终端", "string", "agent_version", "agentversion", "代理版本");
        reg("终端", "string", "container_id", "containerid", "容器id");
        reg("终端", "string", "image_name", "imagename", "容器镜像");
        reg("终端", "string", "pod_name", "podname", "容器组");
        reg("终端", "string", "namespace", "namespacename", "命名空间");
        reg("终端", "string", "cluster_name", "clustername", "集群名称");
        reg("终端", "string", "node_name", "nodename", "节点名称");
        reg("终端", "string", "k8s_resource", "k8sresource", "k8s资源");

        // ================= 数据库 =================
        reg("数据库", "string", "db_name", "dbname", "database", "数据库名");
        reg("数据库", "string", "db_schema", "dbschema", "schema", "模式名");
        reg("数据库", "string", "db_table", "dbtable", "table", "表名");
        reg("数据库", "string", "db_user", "dbuser", "数据库账号");
        reg("数据库", "enum", "db_operation", "dboperation", "sqltype", "数据库操作");
        reg("数据库", "string", "db_statement", "dbstatement", "sql", "statement", "sql语句");
        reg("数据库", "duration", "db_query_time", "dbquerytime", "querytime", "查询耗时");
        reg("数据库", "long", "db_rows_affected", "rowsaffected", "affectedrows", "影响行数");
        reg("数据库", "string", "db_error_code", "dberrorcode", "sqlerrcode", "数据库错误码");
        reg("数据库", "string", "db_instance", "dbinstance", "数据库实例");
        reg("数据库", "string", "db_type", "dbtype", "数据库类型");

        // ================= 云平台 =================
        reg("云平台", "string", "cloud_provider", "cloudprovider", "provider", "云厂商");
        reg("云平台", "string", "cloud_region", "cloudregion", "region", "云地域");
        reg("云平台", "string", "cloud_account_id", "cloudaccountid", "accountid", "云账号id");
        reg("云平台", "string", "cloud_resource_id", "cloudresourceid", "resourceid", "云资源id");
        reg("云平台", "string", "cloud_resource_type", "resourcetype", "云资源类型");
        reg("云平台", "string", "cloud_service", "cloudservice", "service", "云服务");
        reg("云平台", "string", "cloud_action", "cloudaction", "apioperation", "云操作");
        reg("云平台", "string", "cloud_api", "cloudapi", "apiname", "云接口");
        reg("云平台", "string", "cloud_bucket", "bucket", "ossbucket", "存储桶");
        reg("云平台", "string", "cloud_ak_id", "accesskeyid", "akid", "访问密钥id");
        reg("云平台", "string", "cloud_request_id", "cloudrequestid", "requestid2", "云请求id");
        reg("云平台", "int", "cloud_http_status", "cloudhttpstatus", "云响应码");
        reg("云平台", "string", "cloud_error_code", "clouderrorcode", "云错误码");
        reg("云平台", "string", "cloud_vpc_id", "vpcid", "专有网络id");
        reg("云平台", "string", "cloud_subnet_id", "subnetid", "子网id");
        reg("云平台", "string", "cloud_security_group", "securitygroup", "securitygroupid", "安全组");
        reg("云平台", "string", "cloud_project_id", "projectid", "项目id");
        reg("云平台", "string", "cloud_zone", "zone", "可用区");

        // ================= 邮件 =================
        reg("邮件", "email", "mail_from", "mailfrom", "sender", "from", "发件人");
        reg("邮件", "email", "mail_to", "mailto", "recipient", "to", "收件人");
        reg("邮件", "string", "mail_subject", "mailsubject", "subject", "邮件主题");
        reg("邮件", "bytes", "mail_size", "mailsize", "邮件大小");
        reg("邮件", "string", "mail_attachment", "mailattachment", "attachment", "邮件附件");
        reg("邮件", "int", "mail_attachment_count", "attachmentcount", "附件数量");
        reg("邮件", "string", "mail_message_id", "messageid", "邮件id");
        reg("邮件", "enum", "mail_action", "mailaction", "邮件动作");

        // ================= 安全检测 =================
        reg("安全", "string", "attack_type", "attacktype", "攻击类型");
        reg("安全", "string", "attack_name", "attackname", "攻击名称");
        reg("安全", "string", "attack_stage", "attackstage", "killchain", "攻击阶段");
        reg("安全", "string", "cve_id", "cve", "cveid", "漏洞编号");
        reg("安全", "string", "cwe_id", "cwe", "cweid", "弱点编号");
        reg("安全", "float", "cvss_score", "cvss", "cvssscore", "cvss评分");
        reg("安全", "string", "signature_id", "signatureid", "sigid", "ruleid2", "特征id");
        reg("安全", "string", "signature_name", "signaturename", "signame", "特征名称");
        reg("安全", "string", "severity", "severitylevel", "严重度");
        reg("安全", "int", "threat_level", "threatlevel", "level", "risklevel", "威胁等级");
        reg("安全", "int", "risk_score", "riskscore", "risk", "风险分值");
        reg("安全", "float", "confidence", "confidencelevel", "置信度");
        reg("安全", "enum", "action", "act", "secaction", "动作");
        reg("安全", "string", "rule_id", "ruleid", "规则id");
        reg("安全", "string", "rule_name", "rulename", "规则名称");
        reg("安全", "string", "policy_id", "policyid", "策略id");
        reg("安全", "string", "policy_name", "policyname", "策略名称");
        reg("安全", "bool", "blocked_flag", "blocked", "isblocked", "拦截标识");
        reg("安全", "string", "malware_name", "malwarename", "恶意软件名称");
        reg("安全", "string", "malware_family", "malwarefamily", "恶意软件家族");
        reg("安全", "string", "virus_name", "virusname", "病毒名称");
        reg("安全", "bool", "quarantine_flag", "quarantine", "isquarantine", "隔离标识");
        reg("安全", "string", "payload", "payloadcontent", "载荷内容");
        reg("安全", "hash", "payload_hash", "payloadhash", "载荷哈希");
        reg("安全", "string", "request_header", "requestheader", "请求头");
        reg("安全", "string", "response_header", "responseheader", "响应头");
        reg("安全", "string", "exploit_technique", "exploit", "利用技术");
        reg("安全", "string", "mitre_tactic", "tactic", "mitre战术");
        reg("安全", "string", "mitre_technique", "technique", "mitre技术");

        // ================= Syslog / 通用事件 =================
        reg("通用", "int", "facility", "syslogfacility", "facilitycode", "设施");
        reg("通用", "int", "syslog_severity", "syslogseverity", "severitycode", "syslog级别");
        reg("通用", "int", "syslog_version", "syslogversion", "版本");
        reg("通用", "int", "syslog_priority", "priority", "pri", "优先级");
        reg("通用", "string", "program_name", "program", "programname", "appname2", "程序名");
        reg("通用", "string", "msg_id", "msgid", "消息id");
        reg("通用", "string", "structured_data", "sd", "结构化数据");
        reg("通用", "string", "event_id", "eventid", "事件id");
        reg("通用", "string", "event_name", "eventname", "event", "事件名称");
        reg("通用", "string", "event_category", "eventcategory", "category", "cat", "事件分类");
        reg("通用", "string", "event_type", "eventtype", "type", "事件类型");
        reg("通用", "time", "event_time", "eventtime", "logtime", "timestamp", "time", "事件时间");
        reg("通用", "enum", "event_outcome", "outcome", "result", "事件结果");
        reg("通用", "duration", "event_duration", "duration", "事件持续时长");
        reg("通用", "int", "event_count", "count", "eventcount", "事件数量");
        reg("通用", "string", "event_source", "eventsource", "事件来源");
        reg("通用", "enum", "log_level", "loglevel", "levelname", "日志级别");
        reg("通用", "string", "message", "msg", "content", "log", "body", "eventmessage", "日志内容");
        reg("通用", "string", "raw_message", "raw", "original", "rawmessage", "原始日志");
        reg("通用", "string", "template_id", "templateid", "模板id");
        reg("通用", "string", "parser_name", "parsername", "解析器");
        reg("通用", "string", "datasource", "source", "sourcename", "数据源");
        reg("通用", "string", "tenant_id", "tenantid", "租户id");
        reg("通用", "string", "trace_parent", "traceparent", "父链路id");
        reg("通用", "string", "operation", "operationname", "op", "操作");
        reg("通用", "enum", "operation_result", "operationresult", "操作结果");
        reg("通用", "string", "object_type", "objecttype", "对象类型");
        reg("通用", "string", "object_id", "objectid", "对象id");
        reg("通用", "string", "object_name", "objectname", "对象名称");
        reg("通用", "int", "quantity", "qty", "数量");
        reg("通用", "string", "status", "state", "状态");
        reg("通用", "string", "reason", "原因");
        reg("通用", "string", "comment", "remark", "备注");
        reg("通用", "string", "vendor", "vendor2", "manufacturer2", "brand", "厂商");
        reg("通用", "string", "product", "productname", "产品");
    }

    private static void reg(String category, String type, String name, String... aliases) {
        List<String> aliasList = new ArrayList<>(aliases.length + 1);
        aliasList.add(name);
        for (String alias : aliases) {
            if (alias != null && !alias.isBlank()) {
                aliasList.add(alias);
            }
        }
        Dimension dimension = new Dimension(name, category, type, Collections.unmodifiableList(aliasList));
        if (BY_NAME.putIfAbsent(name, dimension) != null) {
            return;
        }
        ALL.add(dimension);
        for (String alias : aliasList) {
            ALIAS_INDEX.putIfAbsent(normalizeKey(alias), name);
        }
    }

    /**
     * 原始字段名归一：camelCase / 点分 / 短横线 / 全大写 统一为下划线小写。
     * 例：sourceIp -> source_ip，SRC-IP -> src_ip，source.ip -> source_ip
     */
    public static String normalizeKey(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = raw.trim();
        boolean hasLower = false;
        for (int i = 0; i < s.length(); i++) {
            if (Character.isLowerCase(s.charAt(i))) {
                hasLower = true;
                break;
            }
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        boolean lastUnderscore = true;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                // 连续大写缩写（如 IP、URL）不拆分：仅当前一字符为小写/数字，
                // 或下一个字符为小写时，才在驼峰边界插入下划线
                boolean camelBoundary = Character.isUpperCase(c) && !lastUnderscore
                        && (Character.isLowerCase(s.charAt(i - 1))
                        || (i + 1 < s.length() && Character.isLowerCase(s.charAt(i + 1))));
                if (hasLower && camelBoundary) {
                    sb.append('_');
                }
                sb.append(Character.toLowerCase(c));
                lastUnderscore = false;
            } else if (!lastUnderscore) {
                sb.append('_');
                lastUnderscore = true;
            }
        }
        if (sb.length() > 0 && sb.charAt(sb.length() - 1) == '_') {
            sb.setLength(sb.length() - 1);
        }
        return sb.toString();
    }

    /** 字段名 -> 规范维度名；未收录返回 null（保留原始别名，不污染维度空间） */
    public static String canonical(String rawKey) {
        String key = normalizeKey(rawKey);
        if (key.isEmpty()) {
            return null;
        }
        Dimension dimension = BY_NAME.get(key);
        if (dimension != null) {
            return dimension.name();
        }
        String alias = ALIAS_INDEX.get(key);
        if (alias != null) {
            return alias;
        }
        // 下划线/连字符差异兜底：source_address / sourceAddress / sourceaddress 视为同一别名
        return key.indexOf('_') < 0 ? null : ALIAS_INDEX.get(key.replace("_", ""));
    }

    /** 规范维度的值类型（ip/port/int/bool/time/url/hash...），未知按 string */
    public static String typeOf(String canonicalName) {
        Dimension d = canonicalName == null ? null : BY_NAME.get(canonicalName);
        return d == null ? "string" : d.type();
    }

    public static boolean contains(String rawKey) {
        return canonical(rawKey) != null;
    }

    public static int size() {
        return ALL.size();
    }

    public static List<Dimension> all() {
        return Collections.unmodifiableList(ALL);
    }

    /** 字典概览：总数 + 按类别统计 */
    public static Map<String, Object> overview() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", ALL.size());
        Map<String, Integer> categories = new TreeMap<>();
        for (Dimension d : ALL) {
            categories.merge(d.category(), 1, Integer::sum);
        }
        result.put("categories", categories);
        return result;
    }
}
