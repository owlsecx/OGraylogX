from __future__ import annotations

import hashlib
import re
from typing import Dict, Set, Tuple

_COMMON_PASSWORDS: Tuple[str, ...] = (
    "admin", "password", "graylog", "changeme", "123456", "12345678", "root", "secret", "Password1",
    "admin123", "graylog123", "letmein", "welcome", "test", "yourpassword", "mypassword", "P@ssw0rd",
    "qwerty", "toor", "default", "graylog2", "Graylog", "Admin", "password123", "",
)

# sha256(pw) → pw   (computed at import, so the table can never drift from the list)
KNOWN_ROOT_HASHES: Dict[str, str] = {hashlib.sha256(p.encode()).hexdigest(): (p or "<empty string>")
                                     for p in _COMMON_PASSWORDS}

_PLACEHOLDER_SECRETS: Set[str] = {
    "", "changeme", "change_me", "change-me", "changeit", "secret", "password", "graylog",
    "somepasswordpepper", "somesaltpleasechangeme", "replacethiswithyourownsecret",
    "pleasechangethisvalue", "forpasswordencryption", "<password_secret>", "your_password_secret",
    "graylog_password_secret", "passwordsecret", "xxxxxxxxxxxxxxxx", "0123456789abcdef",
    "gimmeasecretpleasepleaseplease", "replacemewithmorethan16chars",
}

_SECRET_CONF_KEYS: Tuple[str, ...] = (
    "password_secret", "root_password_sha2", "transport_email_auth_password", "http_tls_key_password",
    "rest_tls_key_password", "web_tls_key_password", "ldap_system_password", "ldap_password",
    "oidc_client_secret", "oauth_client_secret", "elasticsearch_password", "opensearch_password",
)

GRAYLOG_KEYS: Set[str] = set("""
is_leader is_master node_id_file password_secret root_username root_password_sha2 root_email root_timezone bin_dir data_dir plugin_dir
http_bind_address http_publish_uri http_external_uri http_enable_cors http_enable_gzip http_max_header_size http_thread_pool_size http_enable_tls
http_tls_cert_file http_tls_key_file http_tls_key_password trusted_proxies stream_aware_field_types elasticsearch_hosts elasticsearch_connect_timeout
elasticsearch_socket_timeout elasticsearch_idle_timeout elasticsearch_max_total_connections elasticsearch_max_total_connections_per_route
elasticsearch_max_retries elasticsearch_discovery_enabled elasticsearch_discovery_filter elasticsearch_discovery_frequency
elasticsearch_discovery_default_scheme elasticsearch_compression_enabled elasticsearch_use_expect_continue elasticsearch_version
elasticsearch_disable_version_check elasticsearch_index_prefix elasticsearch_template_name elasticsearch_analyzer elasticsearch_shards
elasticsearch_replicas elasticsearch_mute_deprecation_warnings rotation_strategy retention_strategy elasticsearch_max_docs_per_index
elasticsearch_max_number_of_indices elasticsearch_max_size_per_index elasticsearch_max_time_per_index allow_leading_wildcard_searches
allow_highlighting elasticsearch_request_timeout index_ranges_cleanup_interval output_batch_size output_flush_interval output_fault_count_threshold
output_fault_penalty_seconds processbuffer_processors outputbuffer_processors outputbuffer_processor_keep_alive_time
outputbuffer_processor_threads_core_pool_size outputbuffer_processor_threads_max_pool_size udp_recvbuffer_sizes processor_wait_strategy ring_size
inputbuffer_ring_size inputbuffer_processors inputbuffer_wait_strategy message_journal_enabled message_journal_dir message_journal_max_age
message_journal_max_size message_journal_flush_age message_journal_flush_interval message_journal_segment_age message_journal_segment_size
async_eventbus_processors lb_recognition_period_seconds lb_throttle_threshold_percentage stream_processing_timeout stream_processing_max_faults
output_module_timeout stale_leader_timeout stale_master_timeout shutdown_timeout mongodb_uri mongodb_max_connections
mongodb_threads_allowed_to_block_multiplier transport_email_enabled transport_email_hostname transport_email_port transport_email_use_auth
transport_email_auth_username transport_email_auth_password transport_email_use_tls transport_email_use_ssl transport_email_from_email
transport_email_subject_prefix transport_email_web_interface_url transport_email_socket_connection_timeout transport_email_socket_timeout
http_connect_timeout http_read_timeout http_write_timeout http_proxy_uri http_non_proxy_hosts disable_index_optimization
index_optimization_max_num_segments gc_warning_threshold ldap_connection_timeout disable_sigar dashboard_widget_default_cache_time
proxied_requests_thread_pool_size default_events_index_prefix default_system_events_index_prefix enabled_tls_protocols content_packs_loader_enabled
content_packs_dir content_packs_auto_install query_time_range_limit telemetry_enabled integrations_web_interface_uri rest_listen_uri
rest_transport_uri rest_enable_tls rest_tls_cert_file rest_tls_key_file rest_tls_key_password rest_enable_cors web_enable web_listen_uri
web_endpoint_uri web_enable_tls web_tls_cert_file web_tls_key_file web_tls_key_password elasticsearch_cluster_name
elasticsearch_discovery_zen_ping_unicast_hosts datanode_proxy_api_allowlist selfsigned_startup auto_restart_inputs job_scheduler_concurrency_limits
""".split())

_SECURITY_KEYS: Set[str] = {
    "password_secret", "root_password_sha2", "root_username", "http_bind_address", "http_enable_tls",
    "http_tls_cert_file", "http_tls_key_file", "http_tls_key_password", "trusted_proxies",
    "http_enable_cors", "elasticsearch_hosts", "mongodb_uri", "transport_email_use_tls",
    "transport_email_use_ssl", "transport_email_auth_password", "message_journal_enabled",
    "enabled_tls_protocols", "allow_leading_wildcard_searches", "plugin_dir", "rest_listen_uri",
    "web_listen_uri", "http_external_uri", "http_publish_uri",
}

_AUTH_FAIL_RE = re.compile(
    r"(failed\s+password|authentication\s+fail|auth(entication)?[_ ]?fail|login\s+fail|failed\s+login|"
    r"invalid\s+user|logon\s+failure|4625|4771|4776|access\s+denied|pam_unix\(.*\):\s*auth|unauthori[sz]ed)",
    re.I)

_INPUT_KIND: Tuple[Tuple[str, str], ...] = (
    ("gelf.udp", "gelf-udp"), ("gelfudp", "gelf-udp"), ("gelf.tcp", "gelf-tcp"), ("gelftcp", "gelf-tcp"), ("gelf.http", "gelf-http"), ("gelfhttp", "gelf-http"),
    ("beats", "beats"), ("rawtcp", "raw-tcp"), ("raw.tcp", "raw-tcp"), ("rawudp", "raw-udp"), ("raw.udp", "raw-udp"), ("rawhttp", "raw-http"),
    ("syslogudp", "syslog-udp"), ("syslog.udp", "syslog-udp"), ("syslogtcp", "syslog-tcp"), ("syslog.tcp", "syslog-tcp"), ("cef", "cef"), ("netflow", "netflow"),
    ("gelfamqp", "amqp"), ("gelfkafka", "kafka"), ("jsonpath", "http-poll"),
)
