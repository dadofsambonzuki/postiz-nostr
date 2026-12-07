import type { Config } from 'jest';

const config: Config = {
  displayName: 'nestjs-libraries',
  rootDir: __dirname,
  testEnvironment: 'node',
  moduleFileExtensions: ['ts', 'js', 'json'],
  transform: {
    '^.+\\.ts$': [
      'ts-jest',
      {
        tsconfig: '<rootDir>/tsconfig.spec.json',
      },
    ],
    // nostr-tools ships @noble/curves 2.x as ESM-only JS, which jest cannot
    // load untransformed; compile those few node_modules files to CJS too.
    '^.+\\.js$': [
      'ts-jest',
      {
        tsconfig: '<rootDir>/tsconfig.spec.json',
      },
    ],
  },
  transformIgnorePatterns: ['node_modules/(?!(nostr-tools|@noble|@scure)/)'],
  moduleNameMapper: {
    '^@gitroom/nestjs-libraries/(.*)$': '<rootDir>/src/$1',
    '^@gitroom/helpers/(.*)$': '<rootDir>/../helpers/src/$1',
  },
  testMatch: ['<rootDir>/src/**/*.spec.ts'],
};

export default config;
