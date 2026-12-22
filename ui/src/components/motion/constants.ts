export const EASE_PREMIUM: [number, number, number, number] = [0.16, 1, 0.3, 1];
export const SPRING_TACTILE = {
  type: "spring" as const,
  stiffness: 220,
  damping: 30,
  mass: 0.9,
};
export const SPRING_GLIDE = {
  type: "spring" as const,
  stiffness: 180,
  damping: 28,
  mass: 0.95,
};
