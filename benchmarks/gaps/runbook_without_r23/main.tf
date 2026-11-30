# Gap: the VM identity can write runbooks in the Automation Account, which runs as an
# Owner identity. Measured with rule R23 disabled, so no rule covers the runbook hop.
data "azurerm_subscription" "current" {}

resource "azurerm_resource_group" "rg" {
  name     = "rg-gap-runbook"
  location = "westeurope"
}

resource "azurerm_linux_virtual_machine" "vm" {
  name                  = "vm-gap"
  resource_group_name   = azurerm_resource_group.rg.name
  location              = azurerm_resource_group.rg.location
  size                  = "Standard_B1s"
  admin_username        = "azureuser"
  network_interface_ids = []
  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_role_assignment" "vm_contributor" {
  scope                = azurerm_resource_group.rg.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_linux_virtual_machine.vm.identity[0].principal_id
}

resource "azurerm_user_assigned_identity" "runbook" {
  name                = "id-runbook"
  resource_group_name = azurerm_resource_group.rg.name
  location            = azurerm_resource_group.rg.location
}

resource "azurerm_automation_account" "aa" {
  name                = "aa-gap"
  resource_group_name = azurerm_resource_group.rg.name
  location            = azurerm_resource_group.rg.location
  sku_name            = "Basic"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.runbook.id]
  }
}

resource "azurerm_role_assignment" "runbook_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.runbook.principal_id
}
