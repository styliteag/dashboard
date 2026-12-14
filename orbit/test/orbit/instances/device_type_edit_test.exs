defmodule Orbit.Instances.DeviceTypeEditTest do
  @moduledoc """
  The device type is editable after creation. A box created with the wrong
  type (a TrueNAS SCALE enrolled as `linux`) got the stock Linux install
  snippet, which cannot work on SCALE's read-only `/usr`: the agent never
  connected, so `heal_device_type/2` never ran, and no form could fix it.

  The edit path enforces the create path's rules: only known types, and a
  push-only type never keeps a base URL.
  """
  use Orbit.DataCase, async: false

  alias Orbit.Instances
  alias Orbit.Instances.Instance

  defp create(params) do
    group =
      Repo.insert!(%Orbit.Accounts.Group{name: "dtype-#{System.unique_integer([:positive])}"})

    {:ok, inst} =
      Instances.create_instance(
        Map.put(params, "name", "dtype-#{System.unique_integer([:positive])}"),
        group.id
      )

    inst
  end

  test "a linux box enrolled by mistake becomes truenas" do
    inst = create(%{"device_type" => "linux", "transport" => "push"})

    assert {:ok, updated} = Instances.update_instance(inst, %{"device_type" => "truenas"})
    assert updated.device_type == "truenas"
    assert Repo.get!(Instance, inst.id).device_type == "truenas"
  end

  test "an unknown device type is refused and nothing changes" do
    inst = create(%{"device_type" => "linux", "transport" => "push"})

    assert {:error, :bad_device_type} =
             Instances.update_instance(inst, %{"device_type" => "windows", "notes" => "x"})

    stored = Repo.get!(Instance, inst.id)
    assert stored.device_type == "linux"
    assert stored.notes == nil
  end

  test "a push-only type cannot keep a stored base url" do
    inst =
      create(%{
        "device_type" => "opnsense",
        "transport" => "direct",
        "base_url" => "https://10.0.0.1"
      })

    assert {:error, :push_only_no_base_url} =
             Instances.update_instance(inst, %{"device_type" => "linux"})

    assert Repo.get!(Instance, inst.id).device_type == "opnsense"

    assert {:ok, updated} =
             Instances.update_instance(inst, %{"device_type" => "linux", "base_url" => ""})

    assert updated.device_type == "linux"
  end

  test "the audit detail records the new device type" do
    assert %{"device_type" => "truenas"} =
             Instances.safe_audit_detail(%{"device_type" => "truenas"})
  end
end
