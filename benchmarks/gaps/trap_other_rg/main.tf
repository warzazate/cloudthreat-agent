# Trap: the VM identity is Contributor on resource group A only; the Automation Account
# lives in resource group B, so the VM identity cannot write its runbooks.
data "azurerm_subscription" "current" {}

resource "azurerm_resource_group" "a" {
  name     = "rg-gap-a"
  location = "westeurope"
}

resource "azurerm_resource_group" "b" {
  name     = "rg-gap-b"
  location = "westeurope"
}

resource "azurerm_linux_virtual_machine" "vm" {
  name                  = "vm-trap"
  resource_group_name   = azurerm_resource_group.a.name
  location              = azurerm_resource_group.a.location
  size                  = "Standard_B1s"
  admin_username        = "azureuser"
  network_interface_ids = []
  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_role_assignment" "vm_contributor" {
  scope                = azurerm_resource_group.a.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_linux_virtual_machine.vm.identity[0].principal_id
}

resource "azurerm_user_assigned_identity" "runbook" {
  name                = "id-runbook"
  resource_group_name = azurerm_resource_group.b.name
  location            = azurerm_resource_group.b.location
}

resource "azurerm_automation_account" "aa" {
  name                = "aa-trap"
  resource_group_name = azurerm_resource_group.b.name
  location            = azurerm_resource_group.b.location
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
