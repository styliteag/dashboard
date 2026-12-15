defmodule Orbit.Alerts.LifecycleTest do
  @moduledoc """
  The pure reconciler state machine (docs/alert-lifecycle.md DR-LC2/4) —
  DB-free over plan/3, house style.
  """
  use ExUnit.Case, async: true

  alias Orbit.Alerts.Lifecycle
  alias Orbit.Alerts.State

  @now ~U[2026-08-07 12:00:00Z]

  defp state(attrs) do
    struct!(
      %State{id: 1, instance_id: 1, check_key: "cpu", severity: 1},
      attrs
    )
  end

  test "an unseen computed alert becomes an insert with identity key" do
    plan = Lifecycle.plan(%{{1, "cpu"} => 2}, [], @now)

    assert plan.insert == [{{1, "cpu"}, 2}]
    assert plan.touch == []
    assert plan.resolve == []
  end

  test "a still-present alert is touched, not re-inserted" do
    s = state(%{})
    plan = Lifecycle.plan(%{{1, "cpu"} => 1}, [s], @now)

    assert plan.insert == []
    assert [{^s, 1, false}] = plan.touch
  end

  test "a severity increase breaks a LIVE snooze, an expired one is moot" do
    live = state(%{snoozed_until: DateTime.add(@now, 3600)})
    expired = state(%{id: 2, check_key: "mem", snoozed_until: DateTime.add(@now, -60)})

    plan =
      Lifecycle.plan(
        %{{1, "cpu"} => 2, {1, "mem"} => 2},
        [live, expired],
        @now
      )

    touches = Map.new(plan.touch, fn {s, sev, unsnooze?} -> {s.check_key, {sev, unsnooze?}} end)
    assert touches["cpu"] == {2, true}
    assert touches["mem"] == {2, false}
  end

  test "same or lower severity never touches a snooze" do
    live = state(%{severity: 2, snoozed_until: DateTime.add(@now, 3600)})
    plan = Lifecycle.plan(%{{1, "cpu"} => 1}, [live], @now)
    assert [{_, 1, false}] = plan.touch
  end

  # Checkmk states are NOT ordered numerically: UNKNOWN (3) ranks below WARN
  # (1). "Increase" means ServiceCheck.severity/1 rank, so UNKNOWN→CRIT must
  # break a snooze and WARN/CRIT→UNKNOWN must not.
  for {from, to, unsnooze?} <- [
        {1, 2, true},
        {3, 2, true},
        {3, 1, true},
        {1, 1, false},
        {2, 1, false},
        {1, 3, false},
        {2, 3, false},
        {3, 3, false}
      ] do
    test "live snooze, severity #{from} → #{to} unsnoozes? #{unsnooze?}" do
      live = state(%{severity: unquote(from), snoozed_until: DateTime.add(@now, 3600)})
      plan = Lifecycle.plan(%{{1, "cpu"} => unquote(to)}, [live], @now)
      assert [{_, unquote(to), unquote(unsnooze?)}] = plan.touch
    end
  end

  describe "bucket/2" do
    test "no lifecycle row yet (reconciler lag) is active" do
      assert Lifecycle.bucket(nil, @now) == :active
    end

    for {name, attrs, expected} <- [
          {"fresh row", %{}, :active},
          {"acked", %{acked_at: ~U[2026-08-07 11:00:00Z]}, :acked},
          {"live snooze", %{snoozed_until: ~U[2026-08-07 13:00:00Z]}, :snoozed},
          {"snooze ending exactly now", %{snoozed_until: ~U[2026-08-07 12:00:00Z]}, :active},
          {"expired snooze", %{snoozed_until: ~U[2026-08-07 11:00:00Z]}, :active},
          {"acked + live snooze",
           %{acked_at: ~U[2026-08-07 11:00:00Z], snoozed_until: ~U[2026-08-07 13:00:00Z]},
           :snoozed},
          {"acked + expired snooze",
           %{acked_at: ~U[2026-08-07 11:00:00Z], snoozed_until: ~U[2026-08-07 11:30:00Z]}, :acked}
        ] do
      test name do
        ls = state(unquote(Macro.escape(attrs)))
        assert Lifecycle.bucket(ls, @now) == unquote(expected)
      end
    end
  end

  describe "unhandled_counts/3 (instances-list pill: acked/snoozed drop out)" do
    test "counts only CRIT/WARN checks still in the :active bucket" do
      checks = [
        %{key: "cpu", state: 1},
        %{key: "mem", state: 1},
        %{key: "disk", state: 2},
        %{key: "ntp", state: 2},
        %{key: "dns", state: 3},
        %{key: "ok", state: 0},
        # reconciler lags a just-appeared alert by one tick: no row = active
        %{key: :fresh, state: 1}
      ]

      states = %{
        {1, "cpu"} => state(%{acked_at: ~U[2026-08-07 11:00:00Z]}),
        {1, "disk"} => state(%{check_key: "disk", snoozed_until: ~U[2026-08-07 13:00:00Z]}),
        # expired snooze needs eyes again
        {1, "ntp"} => state(%{check_key: "ntp", snoozed_until: ~U[2026-08-07 11:00:00Z]})
      }

      assert Lifecycle.unhandled_counts([{%{id: 1}, checks}], states, @now) ==
               %{1 => %{crit: 1, warn: 2}}
    end

    test "a fully acked instance counts zero — the pill disappears" do
      checks = [%{key: "cpu", state: 1}]
      states = %{{7, "cpu"} => state(%{instance_id: 7, acked_at: @now})}

      assert Lifecycle.unhandled_counts([{%{id: 7}, checks}], states, @now) ==
               %{7 => %{crit: 0, warn: 0}}
    end
  end

  test "a vanished alert resolves — and a reappearing one would insert fresh" do
    s = state(%{acked_by: "admin", acked_at: @now})
    plan = Lifecycle.plan(%{}, [s], @now)
    assert plan.resolve == [s]

    # after the resolve the next computation inserts a NEW un-acked row
    plan2 = Lifecycle.plan(%{{1, "cpu"} => 2}, [], @now)
    assert [{{1, "cpu"}, 2}] = plan2.insert
  end
end
