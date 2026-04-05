module.exports = {
  preset: "ts-jest",
  testEnvironment: "node",
  moduleNameMapper: {
    "^(\\.{1,2}/.*)\\.js$": "$1",
    "^@keyboardguard/shared$": "<rootDir>/../shared/src/index.ts",
    // Stub @noble/ed25519 so Jest doesn't need to parse its ESM syntax
    "^@noble/ed25519$": "<rootDir>/src/__tests__/__mocks__/ed25519.cjs",
  },
  transform: {
    "^.+\\.tsx?$": ["ts-jest", { tsconfig: { module: "CommonJS", moduleResolution: "Node", types: ["jest", "node"] } }],
  },
};
