import { errorMessage } from "../util/errors.ts";
import { parseSchedule } from "./logical/database/cron.ts";

/** When the password of the account that a mount works with should change by itself. */
export interface RotationSettings {
  rotation_schedule: string;
  /** Seconds. */
  rotation_period: number;
  /** Seconds. */
  rotation_window: number;
  rotation_policy: string;
  disable_automated_rotation: boolean;
}

export const NO_ROTATION = "error registering rotation job: error registering rotation job: rotation manager capabilities not supported in Vault community edition";

/** What is wrong with the settings. Automatic rotation is not part of this edition, but they have to make sense all the same. */
export function rotationProblem(settings: RotationSettings): string | undefined {
  const { rotation_schedule: schedule, rotation_period: period, rotation_window: window } = settings;
  if (schedule && period > 0) return "mutually exclusive fields rotation_schedule and rotation_period were both specified; only one of them can be provided";
  if (window > 0 && period > 0) return "rotation_window does not apply to rotation_period";
  if (window > 0 && !schedule) return "cannot use rotation_window without rotation_schedule";
  if (schedule) {
    try {
      parseSchedule(schedule);
    } catch (error) {
      return `failed to parse provided rotation_schedule: ${errorMessage(error)}`;
    }
  }
  if (!settings.disable_automated_rotation && settings.rotation_policy && !schedule && period <= 0) return "rotation_policy requires one of rotation_schedule or rotation_period to be set";
  return undefined;
}

/** Whether the settings ask for something only a rotation manager could do. */
export const wantsRotation = (settings: RotationSettings): boolean => !settings.disable_automated_rotation && (settings.rotation_schedule !== "" || settings.rotation_period > 0);
