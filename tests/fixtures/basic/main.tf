# Hand-written fixture: one example of each case the parser must handle.

variable "principal" {
  type = string
}

data "azurerm_subscription" "current" {}

resource "azuread_user" "alice" {
  user_principal_name = "alice@example.onmicrosoft.com"
  display_name        = "Alice"
}

resource "azuread_service_principal" "app" {
  client_id = "00000000-0000-0000-0000-000000000000"
  owners    = [azuread_user.alice.object_id]
}

resource "azurerm_user_assigned_identity" "uai" {
  name                = "uai"
  resource_group_name = "rg"
  location            = "westeurope"
}

resource "azurerm_linux_virtual_machine" "vm" {
  name = "vm"
  identity {
    type         = "SystemAssigned, UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.uai.id]
  }
}

resource "azurerm_key_vault" "kv" {
  name = "kv"
}

resource "azurerm_role_definition" "reader" {
  name  = "custom-reader"
  scope = data.azurerm_subscription.current.id
  permissions {
    actions = ["Microsoft.KeyVault/vaults/read"]
  }
}

# principal = user-assigned identity, role = custom definition (via split())
resource "azurerm_role_assignment" "uai_kv" {
  scope              = azurerm_key_vault.kv.id
  role_definition_id = split("|", azurerm_role_definition.reader.id)[0]
  principal_id       = azurerm_user_assigned_identity.uai.principal_id
}

# principal = system-assigned identity of the VM, built-in role by name
resource "azurerm_role_assignment" "vm_sub" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_linux_virtual_machine.vm.identity[0].principal_id
}

# principal from a variable: cannot be resolved statically
resource "azurerm_role_assignment" "from_var" {
  scope                = azurerm_key_vault.kv.id
  role_definition_name = "Owner"
  principal_id         = var.principal
}

resource "azuread_directory_role" "admin" {
  display_name = "Application Administrator"
}

resource "azuread_directory_role_member" "app_admin" {
  role_object_id   = azuread_directory_role.admin.object_id
  member_object_id = azuread_service_principal.app.object_id
}

resource "azuread_service_principal" "msgraph" {
  client_id    = "00000003-0000-0000-c000-000000000000"
  use_existing = true
}

# Graph application permission: keep the permission name, not just the API
resource "azuread_app_role_assignment" "graph_perm" {
  app_role_id         = azuread_service_principal.msgraph.app_role_ids["RoleManagement.ReadWrite.Directory"]
  principal_object_id = azuread_service_principal.app.object_id
  resource_object_id  = azuread_service_principal.msgraph.object_id
}

# reference to a resource that is not in this directory
resource "azurerm_storage_account" "sa" {
  name                = "sa"
  resource_group_name = azurerm_resource_group.elsewhere.name
}
