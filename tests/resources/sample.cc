// This program holds the g++ function-name shapes that the folder derivation
// reads.
#include <compare>
#include <cstdio>
#include <exception>
#include <string>

namespace outer {
namespace inner {
namespace deep {

class Widget {
 public:
  explicit Widget(int value) : value_(value) {}
  int Value() const;
  int Apply(int delta) const;

 private:
  int value_;
};

int Widget::Value() const { return value_; }

int Widget::Apply(int delta) const {
  auto add = [this](int amount) { return value_ + amount; };
  return add(delta);
}

}  // namespace deep
}  // namespace inner

template <typename T>
class Box {
 public:
  explicit Box(T value) : value_(value) {}
  T Get() const { return value_; }
  auto operator<=>(const Box&) const = default;

 private:
  T value_;
};

struct Printer {
  int written = 0;
};

Printer& operator<<(Printer& printer, int value) {
  printer.written += std::printf("%d\n", value);
  return printer;
}

int Twice(int value) {
  auto doubled = [](int amount) { return 2 * amount; };
  return doubled(value);
}

struct Left {
  virtual ~Left() = default;
  virtual int LeftId() { return 1; }
};

struct Right {
  virtual ~Right() = default;
  virtual int RightId() { return 2; }
};

// `RightId` reached through `Right` needs a non-virtual thunk.
struct Both : Left, Right {
  int RightId() override { return 3; }
};

struct Base {
  virtual ~Base() = default;
  virtual int BaseId() { return 4; }
};

// `BaseId` reached through the virtual `Base` needs a virtual thunk.
struct Middle : virtual Base {
  int BaseId() override { return 5; }
};

struct Named {
  virtual ~Named() = default;
  virtual int NameId() { return 6; }
};

struct Shape {
  virtual ~Shape() = default;
  virtual Shape* Clone() { return this; }
};

// `Clone` reached through `Shape` needs a covariant return thunk.
struct Circle : Named, Shape {
  Circle* Clone() override { return this; }
};

}  // namespace outer

namespace {

class Hidden {
 public:
  int Peek() const { return 7; }
};

}  // namespace

int TopLevel(int value) { return value + 1; }

int main(int argc, char**) {
  outer::inner::deep::Widget widget(argc);
  outer::Box<int> first(argc);
  outer::Box<int> second(2);
  outer::Box<std::string> label("label");
  outer::Printer printer;
  auto tripled = [](int amount) { return 3 * amount; };
  printer << widget.Value() << widget.Apply(1) << first.Get()
          << ((first <=> second) < 0) << tripled(argc) << outer::Twice(argc)
          << TopLevel(argc) << Hidden().Peek();

  outer::Both both;
  outer::Right* right = &both;
  outer::Middle middle;
  outer::Base* base = &middle;
  outer::Circle circle;
  outer::Shape* shape = &circle;
  printer << right->RightId() << base->BaseId() << (shape->Clone() == shape);
  printer << static_cast<int>(label.Get().size());
  if (printer.written < 0) std::terminate();
  return 0;
}
