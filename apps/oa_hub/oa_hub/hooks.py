app_name = "oa_hub"
app_title = "OA Hub"
app_publisher = "Atrium"
app_description = "English OA workflows and integration contracts"
app_email = "oa-platform@example.test"
app_license = "MIT"

required_apps = ["frappe/erpnext"]

after_install = "oa_hub.install.after_install"
after_migrate = "oa_hub.install.after_migrate"

permission_query_conditions = {
    "OA Contract Request": "oa_hub.permissions.contract_query",
    "OA Expense Request": "oa_hub.permissions.expense_query",
    "OA Leave Request": "oa_hub.permissions.leave_query",
    "OA Approval Task": "oa_hub.permissions.task_query",
}

has_permission = {
    "OA Contract Request": "oa_hub.permissions.request_permission",
    "OA Expense Request": "oa_hub.permissions.request_permission",
    "OA Leave Request": "oa_hub.permissions.request_permission",
    "OA Approval Task": "oa_hub.permissions.task_permission",
}
